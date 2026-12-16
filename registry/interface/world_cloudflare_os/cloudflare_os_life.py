#!/usr/bin/env python3
"""Outbound channel that delivers verified artifacts to Cloudflare OS.

The runtime records an InterfaceOutbound movement for an artifact that a
checkpoint sends to this folder. This process delivers it only when the ledger
also holds an admitted mark for the same run, checkpoint, epoch and artifact
content, and the mark's name is in `required_marks`. Anything else is not sent.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from octopus_content_hash import octopus_content_hash


INTERFACE_ID = os.environ["OCTOPUS_INTERFACE_ID"]
INTERFACE_DIR = os.environ["OCTOPUS_INTERFACE_DIR"]
VAR_DIR = os.path.abspath(os.environ["OCTOPUS_VAR_DIR"])
MOVEMENTS_JSONL = os.environ["OCTOPUS_MOVEMENTS_JSONL"]
BLOBS_DIR = os.environ["OCTOPUS_BLOBS_DIR"]
DESCRIPTOR_PATH = os.path.join(INTERFACE_DIR, "interface.json")
STATE_PATH = os.path.join(VAR_DIR, "cloudflare-os-state.json")
SCHEMA = "octopus.artifact.delivery.v1"
SIGNATURE_VERSION = "v1"
MAX_ROW_BYTES = 1048576
MAX_DESCRIPTOR_BYTES = 262144
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
TRANSIENT_STATUSES = {408, 429}


class ConfigError(RuntimeError):
    pass


class RefusedByReceiver(RuntimeError):
    pass


def log(message):
    sys.stderr.write(f"cloudflare_os {INTERFACE_ID}: {message}\n")
    sys.stderr.flush()


def load_config(path=DESCRIPTOR_PATH):
    with open(path, "rb") as handle:
        descriptor = json.loads(handle.read(MAX_DESCRIPTOR_BYTES + 1))
    if not isinstance(descriptor, dict) or descriptor.get("id") != INTERFACE_ID:
        raise ConfigError("cloudflare_os descriptor identity does not match its folder")
    config = descriptor.get("interface_driver_config")
    if not isinstance(config, dict):
        raise ConfigError("cloudflare_os interface_driver_config is missing")
    url = config.get("endpoint_url")
    if not isinstance(url, str):
        raise ConfigError("cloudflare_os endpoint_url must be a string")
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise ConfigError("cloudflare_os endpoint_url must not carry credentials or a fragment")
    if parts.scheme == "http":
        if parts.hostname not in LOOPBACK_HOSTS:
            raise ConfigError("cloudflare_os endpoint_url must use https outside loopback")
    elif parts.scheme != "https":
        raise ConfigError("cloudflare_os endpoint_url must be an http or https URL")
    if not parts.hostname:
        raise ConfigError("cloudflare_os endpoint_url has no host")
    marks = config.get("required_marks")
    if not isinstance(marks, list) or not marks or not all(isinstance(item, str) and item for item in marks):
        raise ConfigError("cloudflare_os required_marks must be a non-empty list of mark ids")
    for key in ("max_payload_bytes", "verified_index_limit", "delivered_index_limit"):
        if isinstance(config.get(key), bool) or not isinstance(config.get(key), int) or config[key] < 1:
            raise ConfigError(f"cloudflare_os {key} must be a positive integer")
    for key in ("request_timeout_seconds", "retry_backoff_seconds", "retry_backoff_cap_seconds", "poll_seconds"):
        if isinstance(config.get(key), bool) or not isinstance(config.get(key), (int, float)) or config[key] <= 0:
            raise ConfigError(f"cloudflare_os {key} must be a positive number")
    secret_env = config.get("secret_env")
    if not isinstance(secret_env, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", secret_env):
        raise ConfigError("cloudflare_os secret_env must name an environment variable")
    return config


def movement_kind(movement):
    kind = movement.get("kind")
    if isinstance(kind, str):
        return kind, None
    if isinstance(kind, dict) and len(kind) == 1:
        ((name, argument),) = kind.items()
        return name, argument
    return None, None


def interface_endpoint(value):
    if isinstance(value, dict) and set(value) == {"Interface"} and isinstance(value["Interface"], str):
        return value["Interface"]
    return None


def content_hexdigest(content):
    if isinstance(content, list):
        if len(content) != 32 or any(isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 255 for item in content):
            raise ValueError("artifact content is not a 32-byte hash")
        return bytes(content).hex()
    if isinstance(content, str) and re.fullmatch(r"[0-9a-f]{64}", content):
        return content
    raise ValueError("artifact content is not a 32-byte hash")


def mark_key(run, checkpoint, epoch, content):
    return "\n".join((run, checkpoint, str(epoch), content))


def delivery_id_for(key):
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class CloudflareOSChannel:
    def __init__(self, config, secret, blobs_dir, movements_path, state_path, sender=None):
        self.config = config
        self.secret = secret
        self.blobs_dir = blobs_dir
        self.movements_path = movements_path
        self.state_path = state_path
        self.required_marks = set(config["required_marks"])
        self.sender = sender or self._post
        self.state = self._load_state()

    def _load_state(self):
        try:
            with open(self.state_path, "rb") as handle:
                state = json.loads(handle.read(MAX_DESCRIPTOR_BYTES * 64))
            if not isinstance(state, dict):
                raise ConfigError("cloudflare_os state is not an object")
            return state
        except FileNotFoundError:
            return {"offset": None, "verified": {}, "settled": {}}

    def _save_state(self):
        os.makedirs(os.path.dirname(self.state_path), mode=0o700, exist_ok=True)
        temporary = f"{self.state_path}.{os.getpid()}.tmp"
        descriptor = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(self.state, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.state_path)

    def _bounded_put(self, table, key, value, limit):
        table[key] = value
        while len(table) > limit:
            del table[next(iter(table))]

    def _rows(self, offset):
        try:
            handle = open(self.movements_path, "rb")
        except FileNotFoundError:
            return
        with handle:
            handle.seek(offset)
            while True:
                start = handle.tell()
                line = handle.readline(MAX_ROW_BYTES + 2)
                if len(line) > MAX_ROW_BYTES + 1:
                    raise RuntimeError(f"ledger row at byte {start} exceeds {MAX_ROW_BYTES} bytes")
                if not line or not line.endswith(b"\n"):
                    return
                movement = json.loads(line)
                if not isinstance(movement, dict):
                    raise RuntimeError(f"ledger row at byte {start} is not an object")
                yield movement, handle.tell()

    def bootstrap(self):
        """First start: index marks already in the ledger, deliver nothing from before now."""
        if self.state["offset"] is None:
            for movement, end in self._rows(0):
                self._index_mark(movement)
                self.state["offset"] = end
            self.state["offset"] = self.state["offset"] or 0
            self._save_state()
            log("first start: indexed existing marks, delivering from the current ledger end")

    def scan(self):
        changed = False
        for movement, end in self._rows(self.state["offset"] or 0):
            self._index_mark(movement)
            if self._is_own_outbound(movement):
                self._handle_outbound(movement)
                changed = True
            self.state["offset"] = end
            changed = True
        if changed:
            self._save_state()

    def _index_mark(self, movement):
        name, argument = movement_kind(movement)
        if name != "MarkOutcomeAdmitted" or argument not in self.required_marks:
            return
        metadata = movement.get("invocation_metadata")
        if not isinstance(metadata, dict) or metadata.get("name") != argument:
            return
        evidence = metadata.get("evidence")
        if not isinstance(evidence, dict):
            return
        try:
            key = mark_key(metadata["run"], metadata["subject"], metadata["run_epoch"], content_hexdigest(evidence["content"]))
        except (KeyError, TypeError, ValueError):
            return
        self._bounded_put(self.state["verified"], key, argument, self.config["verified_index_limit"])

    def _is_own_outbound(self, movement):
        name, _ = movement_kind(movement)
        return name == "InterfaceOutbound" and interface_endpoint(movement.get("to")) == INTERFACE_ID and interface_endpoint(movement.get("from")) is not None

    def _handle_outbound(self, movement):
        try:
            metadata = movement["invocation_metadata"]["runtime"]
            if metadata.get("interface") != INTERFACE_ID:
                raise ValueError("runtime interface does not match this channel")
            run, checkpoint, epoch = metadata["run"], metadata["checkpoint"], metadata["epoch"]
            artifact = movement["artifact"]
            artifact_id = artifact["id"]
            content = content_hexdigest(artifact["content"])
        except (KeyError, TypeError, ValueError) as error:
            log(f"refused an outbound movement with a malformed reference: {error}")
            return
        key = mark_key(run, checkpoint, epoch, content)
        delivery_id = delivery_id_for(key)
        if delivery_id in self.state["settled"]:
            return
        if key not in self.state["verified"]:
            log(f"not delivered: no admitted mark for artifact {content} at checkpoint {checkpoint}")
            return
        try:
            payload = self._read_payload(content)
        except ValueError as error:
            log(f"not delivered: artifact {content} is unusable: {error}")
            return
        envelope = {
            "schema": SCHEMA,
            "delivery_id": delivery_id,
            "source": {"interface": INTERFACE_ID, "run": run, "checkpoint": checkpoint, "epoch": epoch},
            "verified_by": {"mark": self.state["verified"][key]},
            "artifact": {
                "id": artifact_id,
                "content_hash": content,
                "size_bytes": len(payload),
                "payload_base64": base64.b64encode(payload).decode("ascii"),
            },
        }
        body = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._deliver(delivery_id, body)

    def _read_payload(self, content):
        path = os.path.join(self.blobs_dir, content)
        maximum = self.config["max_payload_bytes"]
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("blob is not a regular file")
            if opened.st_size > maximum:
                raise ValueError(f"payload exceeds {maximum} bytes")
            with os.fdopen(descriptor, "rb") as handle:
                descriptor = -1
                payload = handle.read(maximum + 1)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        if len(payload) > maximum:
            raise ValueError(f"payload exceeds {maximum} bytes")
        if octopus_content_hash(payload) != content:
            raise ValueError("payload does not match its content hash")
        return payload

    def _sign(self, timestamp, body):
        message = f"{timestamp}.".encode("ascii") + body
        return f"{SIGNATURE_VERSION}={hmac.new(self.secret.encode('utf-8'), message, hashlib.sha256).hexdigest()}"

    def _post(self, delivery_id, body):
        timestamp = str(int(time.time()))
        request = urllib.request.Request(
            self.config["endpoint_url"],
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Idempotency-Key": delivery_id,
                "X-Octopus-Interface": INTERFACE_ID,
                "X-Octopus-Timestamp": timestamp,
                "X-Octopus-Signature": self._sign(timestamp, body),
            },
        )
        opener = urllib.request.build_opener(NoRedirect)
        try:
            with opener.open(request, timeout=self.config["request_timeout_seconds"]) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code

    def _deliver(self, delivery_id, body):
        attempt = 0
        while True:
            try:
                status = self.sender(delivery_id, body)
            except (urllib.error.URLError, OSError, TimeoutError) as error:
                status = None
                reason = type(error).__name__
            if status is not None and 200 <= status < 300:
                self.state["settled"][delivery_id] = "delivered"
                self._save_state()
                log(f"delivered {delivery_id[:12]} (attempt {attempt + 1})")
                return
            if status is not None and status not in TRANSIENT_STATUSES and status < 500:
                self.state["settled"][delivery_id] = "refused"
                self._save_state()
                log(f"refused by receiver with status {status}: {delivery_id[:12]}")
                return
            if status is not None:
                reason = f"status {status}"
            attempt += 1
            delay = min(self.config["retry_backoff_cap_seconds"], self.config["retry_backoff_seconds"] * (2 ** min(attempt, 16)))
            log(f"delivery {delivery_id[:12]} failed ({reason}); retrying in {delay}s")
            time.sleep(delay)

    def run_forever(self):
        while True:
            self.scan()
            time.sleep(self.config["poll_seconds"])


def read_secret(config):
    secret = os.environ.get(config["secret_env"], "")
    if not secret:
        raise ConfigError(f"cloudflare_os needs the environment variable {config['secret_env']}")
    return secret


def write_frame(value):
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main():
    os.umask(0o077)
    os.makedirs(VAR_DIR, mode=0o700, exist_ok=True)
    config = load_config()
    channel = CloudflareOSChannel(config, read_secret(config), BLOBS_DIR, MOVEMENTS_JSONL, STATE_PATH)
    channel.bootstrap()
    write_frame({"kind": "ready"})
    log(f"delivering verified artifacts to {urllib.parse.urlsplit(config['endpoint_url']).netloc}")
    channel.run_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        log(f"stopped: {error}")
        raise SystemExit(1)

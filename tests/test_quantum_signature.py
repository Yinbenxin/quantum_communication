import io
import os
import json
import base64
import hashlib
import sys
from pathlib import Path

# Ensure project root is on sys.path so 'app.server' can be imported
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
APP_DIR = ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from app.server import create_app


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def test_quantum_sign_file_returns_expected_payload():
    app = create_app()
    client = app.test_client()

    sample_path = os.path.join(os.path.dirname(__file__), "..", "doc", "test_verify.txt")
    sample_path = os.path.abspath(sample_path)
    assert os.path.exists(sample_path), f"missing sample file: {sample_path}"

    with open(sample_path, "rb") as f:
        resp = client.post(
            "/quantum_sign_file",
            data={"file": (io.BytesIO(f.read()), os.path.basename(sample_path))},
            content_type="multipart/form-data",
        )

    assert resp.status_code == 200, resp.data
    data = resp.get_json()
    assert data and data.get("status") is True

    # Basic structure checks
    for key in [
        "filename",
        "qubits_qpy_b64",
        "signature",
    ]:
        assert key in data, f"missing field: {key}"

    sig = data["signature"]
    assert isinstance(sig, dict)
    for k in ("hash", "indices", "bits", "bases"):
        assert k in sig, f"signature missing field: {k}"
    # k_signature length consistency cannot be inferred from response anymore


def test_quantum_verify_file_with_base64_qubits_and_signature_json():
    app = create_app()
    client = app.test_client()

    sample_path = os.path.join(os.path.dirname(__file__), "..", "doc", "test_verify.txt")
    sample_path = os.path.abspath(sample_path)
    assert os.path.exists(sample_path), f"missing sample file: {sample_path}"

    # 1) Sign
    with open(sample_path, "rb") as f:
        sign_resp = client.post(
            "/quantum_sign_file",
            data={"file": (io.BytesIO(f.read()), os.path.basename(sample_path))},
            content_type="multipart/form-data",
        )
    assert sign_resp.status_code == 200, sign_resp.data
    sign_data = sign_resp.get_json()

    # 2) Verify using base64 qubits
    signature_json = json.dumps(sign_data["signature"], separators=(",", ":"))
    form_data = {
        "signature": signature_json,
        "qubits_qpy_b64": sign_data["qubits_qpy_b64"],
    }
    with open(sample_path, "rb") as f:
        verify_resp = client.post(
            "/quantum_verify_file",
            data={
                **form_data,
                "file": (io.BytesIO(f.read()), os.path.basename(sample_path)),
            },
            content_type="multipart/form-data",
        )
    assert verify_resp.status_code == 200, verify_resp.data
    verify_data = verify_resp.get_json()
    assert verify_data["valid"] is True
    assert verify_data["file_sha256"] == _sha256_file(sample_path)



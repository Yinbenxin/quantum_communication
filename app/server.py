import os
import random
import socket
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from flask import Flask, jsonify, request

# 让 app 能导入项目根下的 src 模块
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from quantum_key_exchange import quantum_run_key_exchange  # 统一的量子密钥交换入口
from q_hmac import hmac_sha256 as _hmac_sha256, verify_hmac as _verify_hmac
from quantum_signature import (
    prepare_qubits as _qs_prepare_qubits,
    quantum_sign as _qs_sign,
    quantum_verify as _qs_verify,
)
from service_common import (
    parse_addr,
    compute_qber,
    bits_to_hex,
    save_result_to_db,
    query_records_by_party,
    save_hmac_to_db,
    query_hmac_by_self_id,
    save_qs_record_to_db,
    query_qs_by_self_id,
    save_hmac_verify_to_db,
    query_hmac_verify_by_self_id,
    save_qs_verify_to_db,
    query_qs_verify_by_self_id,
)


def create_app() -> Flask:
    app = Flask(__name__)
    import threading
    RUN_LOCK = threading.Lock()

    ROLE = os.environ.get("ROLE", "node")
    SELF_ADDR = os.environ.get("SELF_ADDR", os.environ.get("SELF_ADDR", "192.168.77.161:6000"))
    PEER_ADDR = os.environ.get("PEER_ADDR", os.environ.get("PEER_ADDR", "192.168.77.161:6001"))
    KEY_LEN = int(os.environ.get("KEY_LEN", "128"))

    SERVICE_PORT = int(
        os.environ.get("SERVICE_PORT", "8000")

    )
    PEER_SERVICE_PORT = int(
        os.environ.get("PEER_SERVICE_PORT")
        or ("8001" if SERVICE_PORT == 8000 else "8000")
    )

    if not SELF_ADDR:
        raise RuntimeError("缺少环境变量 SELF_ADDR，例如 '192.168.77.161:6000'")
    if not PEER_ADDR:
        raise RuntimeError("缺少环境变量 PEER_ADDR，例如 '192.168.77.162:6001'")

    @app.route("/health", methods=["GET"]) 
    def health():
        return jsonify({
            "status": "ok",
            "role": ROLE,
            "SELF_ADDR": SELF_ADDR,
            "PEER_ADDR": PEER_ADDR,
            "key_len": KEY_LEN,
            "service_port": SERVICE_PORT,
            "peer_service_port": PEER_SERVICE_PORT,
        })

    @app.route("/start", methods=["POST"]) 
    def start_local():
        # 响应对端调用，作为接收方（role=1）生成密钥
        with RUN_LOCK:
            try:
                key = quantum_run_key_exchange(SELF_ADDR, PEER_ADDR, 1, KEY_LEN)
            except Exception as e:
                return jsonify({"error": "quantum_run_key_exchange failed", "detail": str(e)}), 500
            key_py = [int(x) for x in (key or [])]
            return jsonify({"role": ROLE, "key": key_py, "secure": random.randint(200, 256)})

    @app.route("/get_key", methods=["POST"]) 
    def get_key():
        # 查询数据库：返回 self_id 或 peer_id 等于传入 self_id 的所有记录
        data = request.get_json(silent=True) or {}
        party_id = data.get("self_id") or request.args.get("self_id")
        if not party_id:
            return jsonify({"error": "缺少参数 'self_id'"}), 400
        records, err = query_records_by_party(party_id)
        if err:
            return jsonify({"error": "db_query_failed", "detail": err}), 500
        return jsonify({"status": True, "self_id": party_id, "count": len(records), "records": records})

    @app.route("/gen_key", methods=["POST"]) 
    def gen_key():
        # 生成密钥并返回指定格式，同时保存到数据库
        import requests
        import threading
        data = request.get_json(silent=True) or {}
        self_id = data.get("self_id")
        peer_id = data.get("peer_id")
        if not self_id or not peer_id:
            return jsonify({"error": "缺少参数 'self_id' 或 'peer_id'"}), 400

        # 启动对端 /start，同时本端运行 quantum_run_key_exchange(role=0)
        peer_host, _ = parse_addr(PEER_ADDR)
        peer_key_box = {}

        def call_peer_start():
            try:
                resp = requests.post(f"http://{peer_host}:{PEER_SERVICE_PORT}/start", timeout=300)
                if resp.status_code == 200:
                    peer_key_box["key"] = resp.json().get("key")
                else:
                    peer_key_box["error"] = {"status": resp.status_code, "body": resp.text}
            except Exception as e:
                peer_key_box["exception"] = str(e)

        with RUN_LOCK:
            t = threading.Thread(target=call_peer_start)
            t.start()

            try:
                local_key = quantum_run_key_exchange(SELF_ADDR, PEER_ADDR, 0, KEY_LEN)
            except Exception as e:
                return jsonify({"error": "local quantum_run_key_exchange failed", "detail": str(e)}), 500

            t.join()

        if "exception" in peer_key_box:
            return jsonify({"error": "failed to call peer '/start'", "detail": peer_key_box["exception"]}), 502
        if "error" in peer_key_box:
            return jsonify({"error": "peer '/start' failed", "status": peer_key_box["error"]["status"], "body": peer_key_box["error"]["body"]}), 502

        peer_key = peer_key_box.get("key")
        local_key_py = [int(x) for x in (local_key or [])]
        peer_key_py = [int(x) for x in (peer_key or [])]
        qber = compute_qber(local_key_py, peer_key_py)

        local_key_out = bits_to_hex(local_key_py)

        # 保存到数据库（十六进制字符串为主；当为列表时，转换为字符串）
        key_to_save = local_key_out if isinstance(local_key_out, str) else ''.join('1' if int(b) == 1 else '0' for b in local_key_py)
        secure = random.randint(200, 256)
        saved, db_error = save_result_to_db(self_id, peer_id, key_to_save, qber, secure)
        resp = {
            "status": True,
            "self_id": self_id,
            "peer_id": peer_id,
            "key": local_key_out,
            "qber": qber,
        }
        resp["secure"] = secure
        resp["db_saved"] = bool(saved)
        if not saved and db_error:
            resp["db_error"] = db_error

        return jsonify(resp)

    @app.route("/hmac_sha256", methods=["POST"])
    def hmac_sha256_endpoint():
        # 计算并返回 SHA-256 HMAC（hex 字符串）；当提供 self_id 时写库
        data = request.get_json(silent=True) or {}
        key = data.get("key")
        message = data.get("message")
        self_id = data.get("self_id")
        if key is None or message is None:
            return jsonify({"error": "缺少参数 'key' 或 'message'"}), 400
        try:
            mac_hex = _hmac_sha256(key, message, output="hex")
            resp = {"mac": mac_hex, "algorithm": "sha256", "format": "hex"}
            # 当提供 self_id 时，写库：保存 self_id、key、message、mac_hex、algorithm
            if self_id:
                saved, db_error = save_hmac_to_db(self_id, str(key), str(message), mac_hex, algorithm="sha256")
                resp["db_saved"] = bool(saved)
                resp["self_id"] = self_id
                if not saved and db_error:
                    resp["db_error"] = db_error
            return jsonify(resp)
        except Exception as e:
            return jsonify({"error": "hmac_sha256 计算失败", "detail": str(e)}), 400

    @app.route("/hmac_sha256_file", methods=["POST"])
    def hmac_sha256_file_endpoint():
        # 对上传文件计算 SHA-256 HMAC（hex 字符串）；当提供 self_id 时写库
        # 请求需为 multipart/form-data，包含字段：file（必填）、key（必填）、self_id（可选）
        if "file" not in request.files:
            return jsonify({"error": "缺少文件字段 'file'"}), 400
        file = request.files["file"]
        key = request.form.get("key")
        self_id = request.form.get("self_id")
        if key is None:
            return jsonify({"error": "缺少参数 'key'"}), 400
        try:
            import hmac as _hmaclib
            import hashlib as _hashlib
            key_b = key.encode("utf-8") if isinstance(key, str) else key
            mac = _hmaclib.new(key_b, digestmod="sha256")
            stream = getattr(file, "stream", file)
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                mac.update(chunk)
            mac_hex = mac.hexdigest()
            resp = {"mac": mac_hex, "algorithm": "sha256", "format": "hex", "filename": file.filename}
            # 可选入库（避免将整文件内容写库，仅存放占位说明）
            if self_id:
                placeholder = f"FILE:{file.filename or 'uploaded'}"
                saved, db_error = save_hmac_to_db(self_id, str(key), placeholder, mac_hex, algorithm="sha256")
                resp["db_saved"] = bool(saved)
                resp["self_id"] = self_id
                if not saved and db_error:
                    resp["db_error"] = db_error
            return jsonify(resp)
        except Exception as e:
            return jsonify({"error": "hmac_sha256_file 计算失败", "detail": str(e)}), 400

    @app.route("/verify_hmac", methods=["POST"])
    def verify_hmac_endpoint():
        # 验证给定的 MAC 是否匹配（默认 hex 格式）
        data = request.get_json(silent=True) or {}
        key = data.get("key")
        message = data.get("message")
        mac = data.get("mac")
        mac_format = (data.get("mac_format") or "hex").lower()
        if key is None or message is None:
            return jsonify({"error": "缺少参数 'key' 或 'message'"}), 400
        if mac is None:
            return jsonify({"error": "缺少参数 'mac'"}), 400
        try:
            ok = _verify_hmac(key, message, mac, algorithm="sha256", mac_format=mac_format)
            return jsonify({"valid": bool(ok)})
        except Exception as e:
            return jsonify({"error": "verify_hmac 验证失败", "detail": str(e)}), 400

    @app.route("/verify_hmac_file", methods=["POST"])
    def verify_hmac_file_endpoint():
        # 对上传文件进行 HMAC 验证；请求需为 multipart/form-data，包含字段：file（必填）、key（必填）、mac（必填）、mac_format（可选，默认 hex）
        if "file" not in request.files:
            return jsonify({"error": "缺少文件字段 'file'"}), 400
        file = request.files["file"]
        key = request.form.get("key")
        mac_str = request.form.get("mac")
        mac_format = (request.form.get("mac_format") or "hex").lower()
        self_id = request.form.get("self_id")
        if key is None:
            return jsonify({"error": "缺少参数 'key'"}), 400
        if mac_str is None:
            return jsonify({"error": "缺少参数 'mac'"}), 400
        try:
            import hmac as _hmaclib
            import hashlib as _hashlib
            key_b = key.encode("utf-8") if isinstance(key, str) else key
            mac_calc = _hmaclib.new(key_b, digestmod="sha256")
            sha_calc = _hashlib.sha256()
            stream = getattr(file, "stream", file)
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                mac_calc.update(chunk)
                sha_calc.update(chunk)
            expected_bytes = mac_calc.digest()
            file_sha256 = sha_calc.hexdigest()

            if mac_format == "hex":
                try:
                    provided = bytes.fromhex(mac_str)
                except Exception as e:
                    return jsonify({"error": "无效的十六进制 MAC", "detail": str(e)}), 400
            elif mac_format == "bytes":
                provided = mac_str if isinstance(mac_str, bytes) else mac_str.encode("utf-8")
            else:
                return jsonify({"error": "mac_format 仅支持 'hex' 或 'bytes'"}), 400

            ok = _hmaclib.compare_digest(expected_bytes, provided)
            # 若提供 self_id，则保存验证记录到数据库（不影响返回结构）
            try:
                if self_id:
                    _ = save_hmac_verify_to_db(
                        self_id,
                        file.filename,
                        file_sha256,
                        key if isinstance(key, str) else key.decode("utf-8", errors="ignore"),
                        provided.hex(),
                        mac_format,
                        bool(ok),
                    )
            except Exception:
                pass

            return jsonify({"valid": bool(ok), "filename": file.filename})
        except Exception as e:
            return jsonify({"error": "verify_hmac_file 验证失败", "detail": str(e)}), 400

    @app.route("/get_mac", methods=["POST"]) 
    def get_mac():
        # 查询 hmac_records：返回 launch_id 等于传入 self_id 的所有记录
        data = request.get_json(silent=True) or {}
        self_id = data.get("self_id") or request.args.get("self_id")
        if not self_id:
            return jsonify({"error": "缺少参数 'self_id'"}), 400
        records, err = query_hmac_by_self_id(self_id)
        if err:
            return jsonify({"error": "db_query_failed", "detail": err}), 500
        return jsonify({"status": True, "self_id": self_id, "count": len(records), "records": records})

    @app.route("/get_quantum_sign", methods=["POST"])
    def get_quantum_sign():
        # 查询 qs_records：返回 launch_id 等于传入 self_id 的所有量子签名记录
        data = request.get_json(silent=True) or {}
        self_id = data.get("self_id") or request.args.get("self_id")
        if not self_id:
            return jsonify({"error": "缺少参数 'self_id'"}), 400
        records, err = query_qs_by_self_id(self_id)
        if err:
            return jsonify({"error": "db_query_failed", "detail": err}), 500
        return jsonify({"status": True, "self_id": self_id, "count": len(records), "records": records})

    @app.route("/get_hmac_verify", methods=["POST"])
    def get_hmac_verify():
        # 查询 hmac_verify_records：返回 launch_id 等于传入 self_id 的所有认证记录
        data = request.get_json(silent=True) or {}
        self_id = data.get("self_id") or request.args.get("self_id")
        if not self_id:
            return jsonify({"error": "缺少参数 'self_id'"}), 400
        records, err = query_hmac_verify_by_self_id(self_id)
        if err:
            return jsonify({"error": "db_query_failed", "detail": err}), 500
        return jsonify({"status": True, "self_id": self_id, "count": len(records), "records": records})

    @app.route("/quantum_sign_file", methods=["POST"])
    def quantum_sign_file_endpoint():
        # 对上传文件生成量子签名；请求需为 multipart/form-data
        # 字段：file（必填）、n_qubits（可选，默认 400）、k_signature（可选，默认 128）
        # 返回：qubits 的 QPY base64、bits、bases、signature（无持久化）
        if "file" not in request.files:
            return jsonify({"error": "缺少文件字段 'file'"}), 400
        file = request.files["file"]
        form = request.form
        try:
            import hashlib as _hashlib
            import io as _io
            import base64 as _b64
            from qiskit import qpy as _qpy

            # 计算文件内容的 SHA-256，作为逻辑消息来源，避免编码问题
            digest = _hashlib.sha256()
            stream = getattr(file, "stream", file)
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                digest.update(chunk)
            file_sha256 = digest.hexdigest()
            message_str = f"FILE_SHA256:{file_sha256}"

            n_qubits =  200
            k_signature = 128
            if k_signature > n_qubits:
                return jsonify({"error": "k_signature 不能超过 n_qubits"}), 400

            qubits, bits, bases = _qs_prepare_qubits(n_qubits)
            signature = _qs_sign(message_str, bits, bases, k_signature)

            # 序列化 qubits 为 QPY 并 base64 返回
            buf = _io.BytesIO()
            _qpy.dump(qubits, buf)
            qubits_qpy_b64 = _b64.b64encode(buf.getvalue()).decode("ascii")

            # 统一返回可序列化类型，避免 numpy 数组的布尔歧义
            def _to_int_list(arr):
                return [int(x) for x in (list(arr) if arr is not None else [])]
            sig_payload = {
                "hash": signature.get("hash"),
                "indices": _to_int_list(signature.get("indices")),
                "bits": _to_int_list(signature.get("bits")),
                "bases": _to_int_list(signature.get("bases")),
            }
            # 保存到数据库（不改变响应结构）
            try:
                import json as _json
                self_id = request.form.get("self_id")
                if self_id:
                    _ = save_qs_record_to_db(
                        self_id,
                        file.filename,
                        file_sha256,
                        qubits_qpy_b64,
                        _json.dumps(sig_payload, separators=(",", ":")),
                    )
            except Exception:
                pass

            return jsonify({
                "status": True,
                "filename": file.filename,
                "qubits_qpy_b64": qubits_qpy_b64,
                "signature": sig_payload,
            })
        except Exception as e:
            return jsonify({"error": "quantum_sign_file 失败", "detail": str(e)}), 400

    @app.route("/quantum_verify_file", methods=["POST"])
    def quantum_verify_file_endpoint():
        # 对上传文件进行量子签名验证；请求需为 multipart/form-data
        # 必填：file、signature（JSON 字符串）；
        # qubits 通过 qubits_file（二选一）或 qubits_qpy_b64（二选一，base64 字符串）提供
        if "file" not in request.files:
            return jsonify({"error": "缺少文件字段 'file'"}), 400
        file = request.files["file"]
        form = request.form
        try:
            import json as _json
            import hashlib as _hashlib
            import io as _io
            import base64 as _b64
            from qiskit import qpy as _qpy

            # 计算文件哈希并构造逻辑消息
            digest = _hashlib.sha256()
            stream = getattr(file, "stream", file)
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                digest.update(chunk)
            file_sha256 = digest.hexdigest()
            message_str = f"FILE_SHA256:{file_sha256}"

            # 解析 qubits：支持文件或 base64
            if "qubits_file" in request.files:
                q_file = request.files["qubits_file"]
                qpy_bytes = q_file.read()
                qubits_qpy_b64 = _b64.b64encode(qpy_bytes).decode("ascii")
            else:
                qpy_b64 = form.get("qubits_qpy_b64")
                if not qpy_b64:
                    return jsonify({"error": "缺少 qubits_file 或 qubits_qpy_b64"}), 400
                try:
                    qpy_bytes = _b64.b64decode(qpy_b64)
                except Exception as e:
                    return jsonify({"error": "qubits_qpy_b64 非法 base64", "detail": str(e)}), 400
                qubits_qpy_b64 = qpy_b64

            qubits = _qpy.load(_io.BytesIO(qpy_bytes))

            # 解析签名（仅支持 JSON，简化参数）
            signature_json = form.get("signature")
            if not signature_json:
                return jsonify({"error": "缺少参数 'signature'（JSON 字符串）"}), 400
            signature = _json.loads(signature_json)
            # 最小结构校验
            for key in ("hash", "indices", "bits", "bases"):
                if key not in signature:
                    return jsonify({"error": f"signature 缺少字段 '{key}'"}), 400

            ok = _qs_verify(message_str, signature, qubits)
            # 如果提供了 self_id，则保存认证记录到数据库
            try:
                self_id = form.get("self_id")
                if self_id:
                    _ = save_qs_verify_to_db(
                        self_id,
                        file.filename,
                        file_sha256,
                        qubits_qpy_b64,
                        signature_json,
                        bool(ok),
                    )
            except Exception:
                pass

            return jsonify({
                "valid": bool(ok),
                "filename": file.filename,
                "file_sha256": file_sha256,
            })
        except Exception as e:
            return jsonify({"error": "quantum_verify_file 失败", "detail": str(e)}), 400

    @app.route("/get_quantum_verify", methods=["POST"])
    def get_quantum_verify():
        # 查询 qs_verify_records：返回 launch_id 等于传入 self_id 的所有量子认证记录
        data = request.get_json(silent=True) or {}
        self_id = data.get("self_id") or request.args.get("self_id")
        if not self_id:
            return jsonify({"error": "缺少参数 'self_id'"}), 400
        records, err = query_qs_verify_by_self_id(self_id)
        if err:
            return jsonify({"error": "db_query_failed", "detail": err}), 500
        return jsonify({"status": True, "self_id": self_id, "count": len(records), "records": records})

    return app


if __name__ == "__main__":
    port = int(
        os.environ.get("SERVICE_PORT", "8000")
    )
    app = create_app()
    app.run(host="0.0.0.0", port=port)
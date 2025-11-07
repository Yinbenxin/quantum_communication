import os
from typing import List, Tuple


def parse_addr(addr_spec: str) -> Tuple[str, int]:
    host, port_str = addr_spec.rsplit(":", 1)
    return host, int(port_str)


def compute_qber(alice_key: List[int], bob_key: List[int]) -> float:
    min_len = min(len(alice_key or []), len(bob_key or []))
    if min_len == 0:
        return float("inf")
    mismatches = sum(1 for a, b in zip(alice_key[:min_len], bob_key[:min_len]) if a != b)
    return mismatches / min_len


def bits_to_hex(bits: List[int]) -> str:
    if not bits:
        return ""
    bit_str = ''.join('1' if int(b) == 1 else '0' for b in bits)
    pad = (-len(bit_str)) % 8
    if pad:
        bit_str = bit_str + ('0' * pad)
    raw = int(bit_str, 2).to_bytes(len(bit_str) // 8, byteorder='big')
    return raw.hex()


def save_result_to_db(self_id: str, peer_id: str, key_value: str, qber: float, secure: int):
    """保存结果到 MySQL，自动创建缺失数据库与表。表列：launch_id, peer_id, key_hex, qber, secure。"""   
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    if not all([host, user, password, dbname]):
        return False, "missing DB env vars"

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS key_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                peer_id VARCHAR(128) NOT NULL,
                key_hex TEXT NOT NULL,
                qber DOUBLE,
                secure INT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "INSERT INTO key_records (launch_id, peer_id, key_hex, qber, secure) VALUES (%s, %s, %s, %s, %s)",
            (self_id, peer_id, key_value, qber, secure),    
        )
        cur.close(); conn.close()
        return True, None
    except Exception as e:
        return False, str(e)


def query_records_by_party(party_id: str):
    """查询数据库中 launch_id 或 peer_id 等于指定 party_id 的所有记录。"""
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS key_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                peer_id VARCHAR(128) NOT NULL,
                key_hex TEXT NOT NULL,
                qber DOUBLE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "SELECT id, launch_id, peer_id, key_hex, qber, created_at FROM key_records WHERE launch_id=%s OR peer_id=%s ORDER BY created_at DESC",
            (party_id, party_id),
        )
        rows = cur.fetchall()
        records = []
        for idv, sid, pid, key_hex, qber, created_at in rows:
            records.append({
                "id": int(idv) if idv is not None else None,
                "launch_id": sid,
                "peer_id": pid,
                "key": key_hex,
                "qber": float(qber) if qber is not None else None,
                "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
            })
        cur.close(); conn.close()
        return records, None
    except Exception as e:
        return None, str(e)


def save_hmac_to_db(self_id: str, key_text: str, message: str, mac_hex: str, algorithm: str = "sha256"):
    """保存 HMAC 请求与结果到数据库：表 hmac_records。
    列：launch_id(self_id), key_text, message, mac_hex, algorithm, created_at。
    返回 (saved: bool, error: Optional[str])。
    不保存 peer_id。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    if not all([host, user, password, dbname]):
        return False, "missing DB env vars"

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        # 采用新表结构（不含 peer_id，包含 key_text 与 mac_hex）
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS hmac_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                key_text TEXT NOT NULL,
                message TEXT NOT NULL,
                mac_hex TEXT NOT NULL,
                algorithm VARCHAR(32) DEFAULT 'sha256',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        # 插入新结构数据
        cur.execute(
            "INSERT INTO hmac_records (launch_id, key_text, message, mac_hex, algorithm) VALUES (%s, %s, %s, %s, %s)",
            (self_id, key_text, message, mac_hex, algorithm),
        )
        cur.close(); conn.close()
        return True, None
    except Exception as e:
        return False, str(e)


def query_hmac_by_self_id(self_id: str):
    """查询 hmac_records 中 launch_id 等于指定 self_id 的所有记录。
    返回 (records: List[dict], error: Optional[str])。
    采用新表结构：launch_id, key_text, message, mac_hex, algorithm, created_at。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        # 确保新表结构存在（不做迁移，仅创建）
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS hmac_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                key_text TEXT NOT NULL,
                message TEXT NOT NULL,
                mac_hex TEXT NOT NULL,
                algorithm VARCHAR(32) DEFAULT 'sha256',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "SELECT id, launch_id, key_text, message, mac_hex, algorithm, created_at FROM hmac_records WHERE launch_id=%s ORDER BY created_at DESC",
            (self_id,),
        )
        rows = cur.fetchall()
        records = []
        for idv, sid, key_text, msg, mac_hex, algo, created_at in rows:
            records.append({
                "id": int(idv) if idv is not None else None,
                "launch_id": sid,
                "key_text": key_text,
                "message": msg,
                "mac_hex": mac_hex,
                "algorithm": algo,
                "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
            })
        cur.close(); conn.close()
        return records, None
    except Exception as e:
        return None, str(e)


def save_qs_record_to_db(self_id: str, filename: str, file_sha256: str, qubits_qpy_b64: str, signature_json: str):
    """保存量子签名请求与结果到数据库：表 qs_records。
    列：filename, file_sha256, qubits_qpy_b64(LONGTEXT), signature_json(LONGTEXT), created_at。
    返回 (saved: bool, error: Optional[str])。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    if not all([host, user, password, dbname]):
        return False, "missing DB env vars"

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS qs_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_sha256 VARCHAR(64) NOT NULL,
                qubits_qpy_b64 LONGTEXT NOT NULL,
                signature_json LONGTEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "INSERT INTO qs_records (launch_id, filename, file_sha256, qubits_qpy_b64, signature_json) VALUES (%s, %s, %s, %s, %s)",
            (self_id, filename, file_sha256, qubits_qpy_b64, signature_json),
        )
        cur.close(); conn.close()
        return True, None
    except Exception as e:
        return False, str(e)


def save_hmac_verify_to_db(self_id: str, filename: str, file_sha256: str, key_text: str, mac_hex: str, mac_format: str, valid: bool):
    """保存 HMAC 文件验证记录到数据库：表 hmac_verify_records。
    列：launch_id(self_id), filename, file_sha256, key_text, mac_hex, mac_format, valid, created_at。
    返回 (saved: bool, error: Optional[str])。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    if not all([host, user, password, dbname]):
        return False, "missing DB env vars"

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS hmac_verify_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_sha256 VARCHAR(64) NOT NULL,
                key_text TEXT NOT NULL,
                mac_hex TEXT NOT NULL,
                mac_format VARCHAR(16) DEFAULT 'hex',
                valid TINYINT(1) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "INSERT INTO hmac_verify_records (launch_id, filename, file_sha256, key_text, mac_hex, mac_format, valid) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (self_id, filename, file_sha256, key_text, mac_hex, mac_format, 1 if valid else 0),
        )
        cur.close(); conn.close()
        return True, None
    except Exception as e:
        return False, str(e)


def query_hmac_verify_by_self_id(self_id: str):
    """查询 hmac_verify_records 中 launch_id 等于指定 self_id 的所有记录。
    返回 (records: List[dict], error: Optional[str])。
    列：launch_id, filename, file_sha256, key_text, mac_hex, mac_format, valid, created_at。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS hmac_verify_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_sha256 VARCHAR(64) NOT NULL,
                key_text TEXT NOT NULL,
                mac_hex TEXT NOT NULL,
                mac_format VARCHAR(16) DEFAULT 'hex',
                valid TINYINT(1) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "SELECT id, launch_id, filename, file_sha256, key_text, mac_hex, mac_format, valid, created_at FROM hmac_verify_records WHERE launch_id=%s ORDER BY created_at DESC",
            (self_id,),
        )
        rows = cur.fetchall()
        records = []
        for idv, sid, fname, sha, key_text, mac_hex, mac_fmt, valid, created_at in rows:
            records.append({
                "id": int(idv) if idv is not None else None,
                "launch_id": sid,
                "filename": fname,
                "file_sha256": sha,
                "key_text": key_text,
                "mac_hex": mac_hex,
                "mac_format": mac_fmt,
                "valid": bool(valid),
                "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
            })
        cur.close(); conn.close()
        return records, None
    except Exception as e:
        return None, str(e)


def query_qs_by_self_id(self_id: str):
    """查询 qs_records 中 launch_id 等于指定 self_id 的所有记录。
    返回 (records: List[dict], error: Optional[str])。
    列：launch_id, filename, file_sha256, qubits_qpy_b64, signature_json, created_at。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS qs_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_sha256 VARCHAR(64) NOT NULL,
                qubits_qpy_b64 LONGTEXT NOT NULL,
                signature_json LONGTEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "SELECT id, launch_id, filename, file_sha256, qubits_qpy_b64, signature_json, created_at FROM qs_records WHERE launch_id=%s ORDER BY created_at DESC",
            (self_id,),
        )
        rows = cur.fetchall()
        records = []
        for idv, sid, fname, sha, qpy_b64, sig_json, created_at in rows:
            records.append({
                "id": int(idv) if idv is not None else None,
                "launch_id": sid,
                "filename": fname,
                "file_sha256": sha,
                "qubits_qpy_b64": qpy_b64,
                "signature_json": sig_json,
                "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
            })
        cur.close(); conn.close()
        return records, None
    except Exception as e:
        return None, str(e)


def save_qs_verify_to_db(self_id: str, filename: str, file_sha256: str, qubits_qpy_b64: str, signature_json: str, valid: bool):
    """保存量子签名验证记录到数据库：表 qs_verify_records。
    列：launch_id(self_id), filename, file_sha256, qubits_qpy_b64(LONGTEXT), signature_json(LONGTEXT), valid, created_at。
    返回 (saved: bool, error: Optional[str])。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    if not all([host, user, password, dbname]):
        return False, "missing DB env vars"

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS qs_verify_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_sha256 VARCHAR(64) NOT NULL,
                qubits_qpy_b64 LONGTEXT,
                signature_json LONGTEXT NOT NULL,
                valid TINYINT(1) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "INSERT INTO qs_verify_records (launch_id, filename, file_sha256, qubits_qpy_b64, signature_json, valid) VALUES (%s, %s, %s, %s, %s, %s)",
            (self_id, filename, file_sha256, qubits_qpy_b64, signature_json, 1 if valid else 0),
        )
        cur.close(); conn.close()
        return True, None
    except Exception as e:
        return False, str(e)


def query_qs_verify_by_self_id(self_id: str):
    """查询 qs_verify_records 中 launch_id 等于指定 self_id 的所有记录。
    返回 (records: List[dict], error: Optional[str])。
    列：launch_id, filename, file_sha256, qubits_qpy_b64, signature_json, valid, created_at。
    """
    host = os.environ.get("DB_HOST", "10.99.205.9")
    port = int(os.environ.get("DB_PORT", "3306"))
    user = os.environ.get("DB_USER", "root")
    password = os.environ.get("DB_PASSWORD", "Root@123")
    dbname = os.environ.get("DB_NAME", "quantum_key")

    try:
        import pymysql
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
        except pymysql.err.OperationalError as oe:
            if getattr(oe, "args", [None])[0] == 1049:
                boot = pymysql.connect(host=host, port=port, user=user, password=password, charset="utf8mb4", autocommit=True)
                cur_boot = boot.cursor()
                cur_boot.execute(f"CREATE DATABASE IF NOT EXISTS `{dbname}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                cur_boot.close(); boot.close()
                conn = pymysql.connect(host=host, port=port, user=user, password=password, database=dbname, charset="utf8mb4", autocommit=True)
            else:
                raise
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS qs_verify_records (
                id BIGINT PRIMARY KEY AUTO_INCREMENT,
                launch_id VARCHAR(128) NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_sha256 VARCHAR(64) NOT NULL,
                qubits_qpy_b64 LONGTEXT,
                signature_json LONGTEXT NOT NULL,
                valid TINYINT(1) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        cur.execute(
            "SELECT id, launch_id, filename, file_sha256, qubits_qpy_b64, signature_json, valid, created_at FROM qs_verify_records WHERE launch_id=%s ORDER BY created_at DESC",
            (self_id,),
        )
        rows = cur.fetchall()
        records = []
        for idv, sid, fname, sha, qpy_b64, sig_json, valid, created_at in rows:
            records.append({
                "id": int(idv) if idv is not None else None,
                "launch_id": sid,
                "filename": fname,
                "file_sha256": sha,
                "qubits_qpy_b64": qpy_b64,
                "signature_json": sig_json,
                "valid": bool(valid),
                "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
            })
        cur.close(); conn.close()
        return records, None
    except Exception as e:
        return None, str(e)
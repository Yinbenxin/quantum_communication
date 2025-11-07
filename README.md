# 量子通信服务接口文档（统一服务）

## 概述
- 使用同一文件 `app/server.py` 启动服务，通过环境变量区分本端与对端。
- 两端通过 HTTP 协同量子密钥生成流程，并支持 HMAC 计算/验证与结果持久化到数据库。

## 环境变量
### 通信与服务（统一）
- `SELF_ADDR`：本端量子信道地址（示例：`127.0.0.1:6000`）
- `PEER_ADDR`：对端量子信道地址（示例：`127.0.0.1:6001`）
- `KEY_LEN`：密钥目标长度（默认 `128`）
- `SERVICE_PORT`：本端 HTTP 服务端口（默认 `8900`）
- `PEER_SERVICE_PORT`：对端 HTTP 服务端口（默认依据本端推断：当本端为 `8900`，默认 `8001`，反之亦然）
- 兼容旧变量：如未设置 `SELF_ADDR/PEER_ADDR/SERVICE_PORT`，将回退使用 `ALICE_ADDR/BOB_ADDR/ALICE_SERVICE_PORT/BOB_SERVICE_PORT`

### 数据库
- `DB_HOST`：默认 `10.99.205.9`
- `DB_PORT`：默认 `3306`
- `DB_USER`：默认 `root`
- `DB_PASSWORD`：默认 `Root@123`
- `DB_NAME`：默认 `quantum_key`
- 依赖安装（首次写库需安装 `pymysql`）：
```
pip install flask requests pymysql qiskit
```

## 接口
### GET `/health`
- 说明：返回服务状态与关键配置（`SELF_ADDR/PEER_ADDR/key_len/service_port/peer_service_port`）。
- 示例：
```
curl http://10.99.218.233:8900/health
```
- 返回示例：
```
{
  "status": "ok",
  "role": "node",
  "SELF_ADDR": "127.0.0.1:6000",
  "PEER_ADDR": "127.0.0.1:6001",
  "key_len": 128,
  "service_port": 8900,
  "peer_service_port": 8001
}
```

### POST `/gen_key`
- 说明：本端作为发起方（`role=0`）生成密钥并协调对端 `/start`；支持输出 `hex/list`；结果写库。
- 示例：
```
curl -X POST http://10.99.218.234:8900/gen_key \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA","peer_id":"bankB"}'
```
- 返回示例：
```
{
  "status": true,
  "self_id": "bankA",
  "peer_id": "bankB",
  "key": "773cc3683418cf07805e47254030ecab4cf8edced580",
  "qber": 0.0,
  "db_saved": true
}
```

### POST `/get_key`
- 说明：按 `self_id` 查询密钥记录（`launch_id` 或 `peer_id` 匹配）。
- 示例：
```
curl -X POST http://10.99.218.234:8900/get_key \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```
- 返回示例：
```
{
  "status": true,
  "self_id": "bankA",
  "count": 2,
  "records": [
    {
      "id": 1,
      "launch_id": "bankA",
      "peer_id": "bankB",
      "key": "773cc3683418cf07805e47254030ecab4cf8edced580",
      "qber": 0.0,
      "created_at": "2025-11-05T12:00:00Z"
    }
  ]
}
```






### POST `/hmac_sha256_file`
- 说明：对上传文件计算 HMAC-SHA256（hex）。当包含 `self_id` 时写库（保存：`self_id`、`key_text`、占位消息 `FILE:<filename>`、`mac_hex`、`algorithm`）。
- 请求类型：`multipart/form-data`，字段：`file`（必填）、`key`（必填）、`self_id`（可选）
- 示例：
```
curl -X POST http://10.99.218.234:8900/hmac_sha256_file \
  -F "key=secret" \
  -F "file=@doc/test_verify.txt" \
  -F "self_id=bankA"
```
- 返回示例：
```
{
  "mac": "88aab3ede8d3adf94d26ab90d3bafd4a2083070c3bcce9c014ee04a443847c0b",
  "algorithm": "sha256",
  "format": "hex",
  "filename": "file.bin",
  "self_id": "bankA",
  "db_saved": true
}
```

### POST `/get_mac`
- 说明：按 `self_id` 查询 `hmac_records` 的 HMAC 记录（保存：`launch_id(self_id)`、`key_text`、`message`、`mac_hex`、`algorithm`、`created_at`）。
- 示例：
```
curl -X POST http://10.99.218.234:8900/get_mac \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```
- 返回示例：
```
{
  "status": true,
  "self_id": "bankA",
  "count": 1,
  "records": [
    {
      "id": 10,
      "launch_id": "bankA",
      "key_text": "secret",
      "message": "hello",
      "mac_hex": "88aab3ede8d3adf94d26ab90d3bafd4a2083070c3bcce9c014ee04a443847c0b",
      "algorithm": "sha256",
      "created_at": "2025-11-05T12:00:00Z"
    }
  ]
}
```
### POST `/verify_hmac_file`
- 说明：对上传文件进行 HMAC 验证。
- 请求类型：`multipart/form-data`，字段：`file`（必填）、`key`（必填）、`mac`（必填）、`mac_format`（可选，`hex`（默认）或 `bytes`）；当包含 `self_id` 时写库（保存：`launch_id(self_id)`、`filename`、`file_sha256`、`key_text`、`mac_hex`、`mac_format`、`valid`）
- 示例（hex 验证）：
```
curl -X POST http://10.99.218.234:8900/verify_hmac_file \
  -F "key=secret" \
  -F "file=@doc/test_verify.txt" \
  -F "self_id=bankA" \
  -F "mac=f184ffa9cf34d5737e006dfb3aa84545855ba0bb8dc57640ba3190d6df950884"
```
- 返回示例：
```
{"filename":"test_verify.txt","valid":true}
```

### POST `/get_hmac_verify`
- 说明：按 `self_id` 查询文件认证记录（表 `hmac_verify_records`），返回 `launch_id(self_id)`、`filename`、`file_sha256`、`key_text`、`mac_hex`、`mac_format`、`valid`、`created_at`。
- 示例：
```
curl -X POST http://10.99.218.234:8900/get_hmac_verify \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```
- 返回示例：
```
{
  "status": true,
  "self_id": "bankA",
  "count": 1,
  "records": [
    {
      "id": 66,
      "launch_id": "bankA",
      "filename": "test_verify.txt",
      "file_sha256": "<sha256>",
      "key_text": "secret",
      "mac_hex": "f184ffa9cf34d5737e006dfb3aa84545855ba0bb8dc57640ba3190d6df950884",
      "mac_format": "hex",
      "valid": true,
      "created_at": "2025-11-06T09:00:00Z"
    }
  ]
}
```

### POST `/quantum_sign_file`
- 说明：对上传文件生成量子签名，返回量子仓库（QPY base64）、签名子集与必要元信息；不做持久化。
- 请求类型：`multipart/form-data`
- 字段：
  - `file`（必填）上传待签名文件
  - `n_qubits`（可选）默认 `400`
  - `k_signature`（可选）默认 `128`，且不得超过 `n_qubits`
  - `self_id`（可选）提供时将签名记录保存到数据库
- 示例：
```
curl -X POST http://10.99.218.234:8900/quantum_sign_file \
  -F "file=@doc/test_verify.txt" \
  -F "self_id=bankA"
```
- 返回示例（节选）：
```
{
  "status": true,
  "filename": "test_verify.txt",
  "qubits_qpy_b64": "<base64 of QPY>",
  "signature": {
    "hash": "<sha256>",
    "indices": [ ... ],
    "bits": [ ... ],
    "bases": [ ... ]
  }
}
```

### POST `/get_quantum_sign`
- 说明：按 `self_id` 查询量子签名记录（表 `qs_records`），返回 `launch_id(self_id)`、`filename`、`file_sha256`、`qubits_qpy_b64`、`signature_json`、`created_at`。
- 示例：
```
curl -X POST http://10.99.218.234:8900/get_quantum_sign \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```
- 返回示例：
```
{
  "status": true,
  "self_id": "bankA",
  "count": 1,
  "records": [
    {
      "id": 100,
      "launch_id": "bankA",
      "filename": "test_verify.txt",
      "file_sha256": "<sha256>",
      "qubits_qpy_b64": "<base64>",
      "signature_json": "{\"hash\":\"...\",\"indices\":[...],\"bits\":[...],\"bases\":[...]}",
      "created_at": "2025-11-06T12:00:00Z"
    }
  ]
}
```


### POST `/quantum_verify_file`
- 说明：对上传文件进行量子签名验证。仅需文件、量子仓库（文件或 base64）、签名对象（JSON）。
- 请求类型：`multipart/form-data`
- 示例（可选 `self_id=bankA`，提供则会将认证记录写库）：
```
curl -X POST http://10.99.218.234:8900/quantum_verify_file \
  -F "file=@doc/test_verify.txt" \
  -F "qubits_qpy_b64=<qubits_qpy_b64>" \
  -F "signature=<signature_json>" \
  -F "self_id=bankA"
```
- 返回示例：
```
{ "valid": true, "filename": "test_verify.txt", "file_sha256": "<sha256>" }
```
- 说明：当携带 `self_id` 时，认证记录会保存到表 `qs_verify_records`，字段包括：`launch_id(self_id)`, `filename`, `file_sha256`, `qubits_qpy_b64`, `signature_json`, `valid`, `created_at`。

### POST `/get_quantum_verify`
- 说明：查询量子签名认证记录（`qs_verify_records`），按 `self_id`（映射到 `launch_id`）筛选。
- 请求类型：`application/json` 或 `x-www-form-urlencoded`
- 示例：
```
curl -X POST "http://10.99.218.234:8900/get_quantum_verify" \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```
- 返回示例：
```
{
  "status": true,
  "self_id": "bankA",
  "count": 1,
  "records": [
    {
      "id": 1,
      "launch_id": "bankA",
      "filename": "test_verify.txt",
      "file_sha256": "<sha256>",
      "qubits_qpy_b64": "<base64>",
      "signature_json": "{\"hash\":\"...\",\"indices\":[...],\"bits\":[...],\"bases\":[...]}",
      "valid": true,
      "created_at": "2025-11-06T12:00:00Z"
    }
  ]
}
```

## 示例工作流（统一服务，双实例）
### 启动本端与对端（同机示例）
- 端 A：
```
SELF_ADDR=127.0.0.1:6000 PEER_ADDR=127.0.0.1:6001 \
SERVICE_PORT=8900 PEER_SERVICE_PORT=8001 \
KEY_LEN=128 python app/server.py
```
- 端 B：
```
SELF_ADDR=127.0.0.1:6001 PEER_ADDR=127.0.0.1:6000 \
SERVICE_PORT=8001 PEER_SERVICE_PORT=8900 \
KEY_LEN=128 python app/server.py
```

### 发起密钥生成与查询
- 在端 A 发起：
```
curl -X POST http://10.99.218.234:8900/gen_key \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA","peer_id":"bankB"}'
```
- 查询密钥记录：
```
curl -X POST http://10.99.218.234:8900/get_key \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```
- 查询 HMAC 记录：
```
curl -X POST http://10.99.218.234:8900/get_mac \
  -H "Content-Type: application/json" \
  -d '{"self_id":"bankA"}'
```

## 备注
- `/start` 返回列表形式的密钥；获得列表；`/get_key` 为数据库查询接口，返回匹配记录数组。
- 未进行表迁移：如数据库中仍存在旧结构的 `hmac_records`，请手动删除旧表或使用新数据库，以避免结构不一致导致的插入/查询失败。
# MQTT+UDP 到 WebSocket 桥接服务

## 项目概述

本项目是基于虾哥开源的 [MQTT+UDP 到 WebSocket 桥接服务](https://github.com/78/xiaozhi-mqtt-gateway)，进行了修改，以适应[xiaozhi-esp32-server](https://github.com/xinnan-tech/xiaozhi-esp32-server)。

## 部署使用
部署使用请[参考这里](https://github.com/xinnan-tech/xiaozhi-esp32-server/blob/main/docs/mqtt-gateway-integration.md)。

## 设备管理接口说明

### 接口认证

API请求需要在请求头中包含有效的`Authorization: Bearer xxx`令牌，令牌生成规则如下：

1. 获取当前日期，格式为`yyyy-MM-dd`（例如：2025-09-15）
2. 获取.env文件中配置的`MQTT_SIGNATURE_KEY`值
3. 将日期字符串与MQTT_SIGNATURE_KEY连接（格式：`日期+MQTT_SIGNATURE_KEY`）
4. 对连接后的字符串进行SHA256哈希计算
5. 哈希结果即为当日有效的Bearer令牌

**注意**：服务启动时会自动计算并打印当日的临时密钥，方便测试使用。


### 接口1 设备指令下发API，支持MCP指令、notify异步语音通知并返回设备响应
``` shell
curl --location --request POST 'http://localhost:8007/api/commands/lichuang-dev@@@a0_85_e3_f4_49_34@@@aeebef32-f0ef-4bce-9d8a-894d91bc6932' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer your_daily_token' \
--data-raw '{"type": "mcp", "payload": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "self.get_device_status", "arguments": {}}}}'
```

#### notify 异步语音通知

支持下发 `type: "notify"` 消息，设备在 MQTT 控制连接保持在线且处于 Idle 状态时，会直接播放 `audio_url` 指向的单声道 Ogg Opus 音频并同步显示字幕，不会打开 UDP 音频通道、不会启用麦克风，播完自动回到 Idle。适合「定时提醒 / 闹钟 / 第三方事件通知」这类场景。协议见 [78/xiaozhi-esp32 docs/notify.md](https://github.com/78/xiaozhi-esp32/blob/main/docs/notify.md)。

字段说明：

- `audio_url`（必填）：`http://` 或 `https://` 地址，必须指向单声道 Ogg Opus 音频（设备不跟随重定向）。
- `subtitles`（可选）：`[{ "start_ms": 0, "text": "字幕文本" }]`，设备按 `start_ms` 排序，播放到对应时间点时更新显示。

消息为尽力下发（best effort），仅对在线设备生效，不缓存离线通知；下发成功仅表示已写入设备连接，不确认设备已播放。

``` shell
curl --location --request POST 'http://localhost:8007/api/commands/lichuang-dev@@@a0_85_e3_f4_49_34@@@aeebef32-f0ef-4bce-9d8a-894d91bc6932' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer your_daily_token' \
--data-raw '{"type": "notify", "audio_url": "http://192.168.1.10:8000/reminder.ogg", "subtitles": [{"start_ms": 0, "text": "该吃药了"}]}'
```

### 接口2 设备状态查询API，支持查询设备是否在线

``` shell
curl --location --request POST 'http://localhost:8007/api/devices/status' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer your_daily_token' \
--data-raw '{
    "deviceIds": [
        "lichuang-dev@@@a0_85_e3_f4_49_34@@@aeebef32-f0ef-4bce-9d8a-894d91bc6932"
    ]
}'
```
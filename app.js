// Description: MQTT+UDP 到 WebSocket 的桥接
// Author: terrence@tenclass.com
// Date: 2025-03-12

require('dotenv').config();
const net = require('net');
const debugModule = require('debug');
const debug = debugModule('mqtt-server');
const crypto = require('crypto');
const dgram = require('dgram');
const Emitter = require('events');
const WebSocket = require('ws');
const { MQTTProtocol } = require('./mqtt-protocol');
const { ConfigManager } = require('./utils/config-manager');
const { CallManager } = require('./utils/call-manager');
const { validateMqttCredentials } = require('./utils/mqtt_config_v2');
const {
    UDP_TYPE_AUDIO,
    UDP_TYPE_PROBE_PING,
    buildPong,
    ConnectionIdAllocator
} = require('./utils/udp-probe');

/** UDP 序号比较，处理 uint32 回绕 */
function isNewerSequence(sequence, lastSequence) {
    return ((sequence - lastSequence) | 0) > 0;
}

// 探活巡检参数：PROBE_STALE_MS ≈ 探测周期(30s) + 轮预算(5s) + 余量，单位均为秒
const PROBE_FIRST_PING_GRACE_MS = 10000;
const PROBE_STALE_MS = 45000;
const PROBE_SUMMARY_INTERVAL = Math.max(1, parseInt(process.env.PROBE_SUMMARY_INTERVAL_S, 10) || 60);

// libopus-wasm 编码器缓存（用于生成静音帧）
let opusEncoderPromise = null;
let opusEncoder = null;
let cachedSilenceFrame = null;  // 预编码的静音帧，启动时生成

async function warmupOpusEncoder() {
    const encoder = await getOpusEncoder();
    // 预编码一个静音帧缓存起来，发送时直接用
    const silentPCM = new Int16Array(960);
    const encoded = encoder.encode(silentPCM, { frameSize: 960 });
    cachedSilenceFrame = Buffer.from(encoded);
    console.log(`OPUS encoder warmed up, silence frame size: ${cachedSilenceFrame.length}`);
}

function getOpusEncoder() {
    if (opusEncoder) return Promise.resolve(opusEncoder);
    if (!opusEncoderPromise) {
        opusEncoderPromise = (async () => {
            const libopus = await import('libopus-wasm');
            opusEncoder = await libopus.createEncoder({
                channels: 1,
                sampleRate: 16000,
                frameSize: 960,  // 60ms at 16kHz = 960 samples
            });
            return opusEncoder;
        })();
    }
    return opusEncoderPromise;
}

function generateOpusSilenceFrame() {
    return cachedSilenceFrame;
}

// 确保编码器已初始化（启动时调用一次）
warmupOpusEncoder().catch(e => console.error('OPUS encoder init failed:', e));


function setDebugEnabled(enabled) {
    if (enabled) {
        debugModule.enable('mqtt-server');
    } else {
        debugModule.disable();
    }
}

const configManager = new ConfigManager('mqtt.json');
configManager.on('configChanged', (config) => {
    setDebugEnabled(config.debug);
});

setDebugEnabled(configManager.get('debug'));

class WebSocketBridge extends Emitter {
    constructor(connection, protocolVersion, macAddress, uuid, userData) {
        super();
        this.connection = connection;
        this.macAddress = macAddress;
        this.uuid = uuid;
        this.userData = userData;
        this.wsClient = null;
        this.protocolVersion = protocolVersion;
        this.deviceSaidGoodbye = false;
        this.sessionId = null;
        this.startTime = Date.now();
        this.initializeChatServer();
    }

    initializeChatServer() {
        const devMacAddresss = configManager.get('development')?.mac_addresss || [];
        let chatServers;
        if (devMacAddresss.includes(this.macAddress)) {
            chatServers = configManager.get('development')?.chat_servers;
        } else {
            chatServers = configManager.get('production')?.chat_servers;
        }
        if (!chatServers) {
            throw new Error(`未找到 ${this.macAddress} 的聊天服务器`);
        }
        this.chatServer = chatServers[Math.floor(Math.random() * chatServers.length)];
    }

    async connect(audio_params, features) {
        return new Promise((resolve, reject) => {
            // 生成WebSocket认证token
            let authorization = "test-token";
            const serverSecret = process.env.SERVER_SECRET;
            if (serverSecret) {
                const clientId = this.uuid || 'default-client-id';
                const username = this.macAddress;
                const timestamp = Math.floor(Date.now() / 1000);

                // 构建签名内容: clientId|username|timestamp
                const content = `${clientId}|${username}|${timestamp}`;

                // 生成HMAC-SHA256签名
                const hmac = crypto.createHmac('sha256', serverSecret);
                hmac.update(content);
                const signature = hmac.digest();

                // Base64 URL-safe编码签名(去除填充符=)
                const signatureBase64 = signature.toString('base64url');

                // 生成认证token: signature.timestamp
                authorization = `${signatureBase64}.${timestamp}`;
            }

            const headers = {
                'device-id': this.macAddress,
                'protocol-version': '2',
                'authorization': `Bearer ${authorization}`
            };
            if (this.uuid) {
                headers['client-id'] = this.uuid;
            }
            if (this.userData && this.userData.ip) {
                headers['x-forwarded-for'] = this.userData.ip;
            }
            this.wsClient = new WebSocket(this.chatServer, { headers });

            this.wsClient.on('open', () => {
                this.sendJson({
                    type: 'hello',
                    version: 2,
                    transport: 'websocket',
                    audio_params,
                    features
                });
            });

            this.wsClient.on('message', (data, isBinary) => {
                if (isBinary) {
                    const timestamp = data.readUInt32BE(8);
                    const opusLength = data.readUInt32BE(12);
                    const opus = data.subarray(16, 16 + opusLength);
                    // 二进制数据通过UDP发送
                    this.connection.sendUdpMessage(opus, timestamp);
                } else {
                    // JSON数据通过MQTT发送
                    let message = null;
                    try {
                        message = JSON.parse(data.toString());
                    } catch (e) {
                        console.warn(`AI 服务端下发非法 JSON，已忽略: ${e.message}`);
                        return;
                    }
                    if (!message || typeof message !== 'object' || Array.isArray(message)) {
                        console.warn('AI 服务端下发非对象消息，已忽略');
                        return;
                    }
                    if (message.type === 'hello') {
                        resolve(message);
                    } else if (message.type === 'mcp' &&
                        this.connection.mcpCachedTools &&
                        ['notifications/initialized', 'tools/list'].includes(message.payload.method)) {
                        this.connection.onMcpMessageFromBridge(message);
                    } else {
                        this.connection.sendMqttMessage(JSON.stringify(message));
                    }
                }
            });

            this.wsClient.on('error', (error) => {
                console.error(`WebSocket error for device ${this.macAddress}:`, error);
                this.emit('close');
                reject(error);
            });

            this.wsClient.on('close', () => {
                this.emit('close');
            });
        });
    }

    sendJson(message) {
        if (this.wsClient && this.wsClient.readyState === WebSocket.OPEN) {
            this.wsClient.send(JSON.stringify(message));
        }
    }

    sendAudio(opus, timestamp) {
        if (this.wsClient && this.wsClient.readyState === WebSocket.OPEN) {
            const buffer = Buffer.alloc(16 + opus.length);
            buffer.writeUInt32BE(timestamp, 8);
            buffer.writeUInt32BE(opus.length, 12);
            buffer.set(opus, 16);
            this.wsClient.send(buffer, { binary: true });
        } else {
            console.error(`WebSocket连接不可用，无法发送音频数据`);
        }
    }

    isAlive() {
        return this.wsClient && this.wsClient.readyState === WebSocket.OPEN;
    }

    close() {
        if (this.wsClient) {
            this.wsClient.close();
            this.wsClient = null;
        }
    }
}

const MacAddressRegex = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

/**
 * MQTT连接类
 * 负责应用层逻辑处理
 */
class MQTTConnection {
    constructor(socket, connectionId, server) {
        this.server = server;
        this.connectionId = connectionId;
        this.clientId = null;
        this.username = null;
        this.password = null;
        this.bridge = null;
        this.udp = {
            remoteAddress: null,
            cookie: null,
            localSequence: 0,
            remoteSequence: 0,
            hasRemoteSequence: false,
            // udp_probe 协商状态
            probeEnabled: false,
            probeSeq: 0,
            probeLastAt: 0,
            probeCount: 0,
            probeLogged: false,
            probeWarnedNoPing: false,
            probeWarnedStale: false
        };
        this.headerBuffer = Buffer.alloc(16);
        this.mcpPendingRequests = {};

        // 提取真实的客户端IP
        this.realClientIp = socket.remoteAddress;

        // 创建协议处理器，并传入socket
        this.protocol = new MQTTProtocol(socket, configManager);

        this.setupProtocolHandlers();
    }

    setupProtocolHandlers() {
        // 设置协议事件处理
        this.protocol.on('connect', (connectData) => {
            this.handleConnect(connectData);
        });

        this.protocol.on('publish', (publishData) => {
            this.handlePublish(publishData);
        });

        this.protocol.on('subscribe', (subscribeData) => {
            this.handleSubscribe(subscribeData);
        });

        this.protocol.on('disconnect', () => {
            this.handleDisconnect();
        });

        this.protocol.on('close', () => {
            debug(`${this.clientId} 客户端断开连接`);
            this.server.removeConnection(this);
        });

        this.protocol.on('error', (err) => {
            debug(`${this.clientId} 连接错误:`, err);
            this.close();
        });

        this.protocol.on('protocolError', (err) => {
            debug(`${this.clientId} 协议错误:`, err);
            this.close();
        });
    }

    handleConnect(connectData) {
        this.clientId = connectData.clientId;
        this.username = connectData.username;
        this.password = connectData.password;

        debug('客户端连接:', {
            clientId: this.clientId,
            username: this.username,
            password: this.password,
            protocol: connectData.protocol,
            protocolLevel: connectData.protocolLevel,
            keepAlive: connectData.keepAlive
        });

        const parts = this.clientId.split('@@@');
        if (parts.length === 3) { // GID_test@@@mac_address@@@uuid
            const validated = validateMqttCredentials(this.clientId, this.username, this.password, this.realClientIp);
            this.groupId = validated.groupId;
            this.macAddress = validated.macAddress;
            this.uuid = validated.uuid;
            this.userData = validated.userData;
        } else if (parts.length === 2) { // GID_test@@@mac_address
            this.groupId = parts[0];
            this.macAddress = parts[1].replace(/_/g, ':');
            if (!MacAddressRegex.test(this.macAddress)) {
                debug('无效的 macAddress:', this.macAddress);
                this.close();
                return;
            }
        } else {
            debug('无效的 clientId:', this.clientId);
            this.close();
            return;
        }
        this.replyTo = `devices/p2p/${parts[1]}`;

        this.server.addConnection(this);
        this.initializeDeviceTools();
    }

    handleSubscribe(subscribeData) {
        debug('客户端订阅主题:', {
            clientId: this.clientId,
            topic: subscribeData.topic,
            packetId: subscribeData.packetId
        });

        // 发送 SUBACK
        this.protocol.sendSuback(subscribeData.packetId, 0);
    }

    handleDisconnect() {
        debug('收到断开连接请求:', { clientId: this.clientId });
        // 清理连接
        this.server.removeConnection(this);
    }

    close() {
        this.closing = true;
        // 清理所有未完成的 MCP 请求
        for (const request of Object.values(this.mcpPendingRequests)) {
            request.reject(new Error('Connection closed'));
        }
        this.mcpPendingRequests = {};

        // 清理设备通话状态
        if (this.macAddress) {
            const peerConn = this.server.callManager.getPeerConnection(this.macAddress);
            // 必须先获取session_id，再调用clearDevice（因为clearDevice会删除callSessionIds）
            const peerSessionId = peerConn ? this.server.callManager.getCallSessionId(peerConn.macAddress) : null;
            this.server.callManager.clearDevice(this.macAddress);
            if (peerConn && peerSessionId) {
                peerConn.sendMqttMessage(JSON.stringify({ type: 'goodbye', session_id: peerSessionId, reason: '对方已离开' }));
            }
        }

        if (this.bridge) {
            this.bridge.close();
            this.bridge = null;
        }

        this.protocol.close();
    }

    checkKeepAlive() {
        const now = Date.now();
        const keepAliveInterval = this.protocol.getKeepAliveInterval();

        // 如果keepAliveInterval为0，表示不需要心跳检查
        if (keepAliveInterval === 0 || !this.protocol.isConnected) return;

        const lastActivity = this.protocol.getLastActivity();
        const timeSinceLastActivity = now - lastActivity;

        // 如果超过心跳间隔，关闭连接
        if (timeSinceLastActivity > keepAliveInterval) {
            debug('心跳超时，关闭连接:', this.clientId);
            this.close();
        }
    }

    handlePublish(publishData) {
        debug('收到发布消息:', {
            clientId: this.clientId,
            topic: publishData.topic,
            payload: publishData.payload,
            qos: publishData.qos
        });

        if (publishData.qos === 2) {
            debug('不支持的 QoS 级别:', publishData.qos, '关闭连接');
            this.close();
            return;
        }

        // QoS 1 先 ACK，坏负载不重传
        if (publishData.qos === 1 && publishData.packetId !== null && publishData.packetId !== undefined) {
            this.protocol.sendPuback(publishData.packetId);
        }

        let json = null;
        try {
            json = JSON.parse(publishData.payload);
        } catch (e) {
            console.warn(`${this.clientId} 收到非法 JSON 负载，已忽略: ${e.message}`);
            return;
        }
        if (!json || typeof json !== 'object' || Array.isArray(json)) {
            console.warn(`${this.clientId} 负载不是 JSON 对象，已忽略`);
            return;
        }

        if (json.type === 'hello') {
            if (json.version !== 3) {
                debug('不支持的协议版本:', json.version, '关闭连接');
                this.close();
                return;
            }
            this.parseHelloMessage(json).catch(error => {
                debug('处理 hello 消息失败:', error);
                this.close();
            });
        } else {
            this.parseOtherMessage(json).catch(error => {
                debug('处理其他消息失败:', error);
                this.close();
            });
        }
    }

    sendMqttMessage(payload) {
        debug(`发送消息到 ${this.replyTo}: ${payload}`);
        this.protocol.sendPublish(this.replyTo, payload, 0, false, false);
    }

    sendUdpMessage(payload, timestamp) {
        if (!this.udp.remoteAddress) {
            debug(`设备 ${this.clientId} 未连接，无法发送 UDP 消息`);
            return;
        }
        this.udp.localSequence++;
        const header = this.generateUdpHeader(payload.length, timestamp, this.udp.localSequence);
        const cipher = crypto.createCipheriv(this.udp.encryption, this.udp.key, header);
        const message = Buffer.concat([header, cipher.update(payload), cipher.final()]);
        this.server.sendUdpMessage(message, this.udp.remoteAddress);
    }

    generateUdpHeader(length, timestamp, sequence) {
        // 重用预分配的缓冲区
        this.headerBuffer.writeUInt8(1, 0);
        this.headerBuffer.writeUInt16BE(length, 2);
        this.headerBuffer.writeUInt32BE(this.connectionId, 4);
        this.headerBuffer.writeUInt32BE(timestamp, 8);
        this.headerBuffer.writeUInt32BE(sequence, 12);
        return Buffer.from(this.headerBuffer); // 返回副本以避免并发问题
    }

    async parseHelloMessage(json) {
        const probe = this.server.resolveProbeCapability(json.features);
        if (!probe.ok) {
            console.error(`${this.clientId} udp_probe 协商失败: ${probe.reason}`);
            this.sendMqttMessage(JSON.stringify({ type: 'error', message: `invalid features: ${probe.reason}` }));
            this.close();
            return;
        }

        debug(`UDP 探活协商: ${this.clientId} ${probe.enabled ? '开启' : '未开启(legacy)'}`);

        this.udp = {
            ...this.udp,
            key: crypto.randomBytes(16),
            nonce: this.generateUdpHeader(0, 0, 0),
            encryption: 'aes-128-ctr',
            remoteSequence: 0,
            localSequence: 0,
            startTime: Date.now(),
            hasRemoteSequence: false,
            probeEnabled: probe.enabled,
            probeSeq: 0,
            probeLastAt: 0,
            probeCount: 0,
            probeLogged: false,
            probeWarnedNoPing: false,
            probeWarnedStale: false
        }

        if (this.bridge) {
            debug(`${this.clientId} 收到重复 hello 消息，关闭之前的 bridge`);
            this.bridge.superseded = true;
            this.bridge.close();
            await new Promise(resolve => setTimeout(resolve, 100));
        }
        const bridge = new WebSocketBridge(this, json.version, this.macAddress, this.uuid, this.userData);
        this.bridge = bridge;
        bridge.on('close', () => {
            const seconds = (Date.now() - bridge.startTime) / 1000;
            // 被新 hello 顶替
            if (bridge.superseded) {
            } else if (!bridge.sessionId) {
                // 会话未建立，无 goodbye 可回
                debug(`${this.clientId} 会话未建立，跳过 goodbye`);
            } else {
                console.log(`通话结束: ${this.clientId} Session: ${bridge.sessionId} Duration: ${seconds}s`);
                if (!this.server.callManager.isInCall(this.macAddress) && !bridge.deviceSaidGoodbye) {
                    this.sendMqttMessage(JSON.stringify({ type: 'goodbye', session_id: bridge.sessionId }));
                }
            }
            if (this.bridge === bridge) {
                this.bridge = null;
            }
            if (this.closing) {
                this.protocol.close();
            }
        });

        try {
            console.log(`通话开始: ${this.clientId} Protocol: ${json.version} ${this.bridge.chatServer}`);

            // 设备重新连接AI服务端，清理之前的通话状态
            // 必须先获取通话session_id，再调用clearDevice（因为clearDevice会删除session_id）
            const callSessionId = this.server.callManager.getCallSessionId(this.macAddress);
            const clearResult = this.server.callManager.clearDevice(this.macAddress);
            if (clearResult.peerMac) {
                const peerConn = this.server.getConnectionByMac(clearResult.peerMac);
                if (peerConn) {
                    const goodbyeSessionId = callSessionId || this.udp.session_id;
                    peerConn.sendMqttMessage(JSON.stringify({ type: 'goodbye', session_id: goodbyeSessionId }));
                    console.log(`通话状态已清理，已通知对方 ${clearResult.peerMac} 发送 goodbye, session=${goodbyeSessionId}`);
                }
            }

            const helloReply = await bridge.connect(json.audio_params, json.features);
            if (bridge.superseded) return;
            this.udp.session_id = helloReply.session_id;
            bridge.sessionId = helloReply.session_id;

            const reply = {
                type: 'hello',
                version: json.version,
                session_id: this.udp.session_id,
                transport: 'udp',
                udp: {
                    server: this.server.publicIp,
                    port: this.server.udpPort,
                    encryption: this.udp.encryption,
                    key: this.udp.key.toString('hex'),
                    nonce: this.udp.nonce.toString('hex'),
                },
                audio_params: helloReply.audio_params
            };
            if (this.udp.probeEnabled) {
                reply.features = { udp_probe: true };
            }
            this.sendMqttMessage(JSON.stringify(reply));
        } catch (error) {
            if (bridge.superseded) return;
            this.sendMqttMessage(JSON.stringify({ type: 'error', message: '处理 hello 消息失败' }));
            console.error(`${this.clientId} 处理 hello 消息失败: ${error}`);
        }
    }

    async parseOtherMessage(json) {
        if (json.type === 'mcp') {
            const { id, error, result } = json.payload;
            const request = this.mcpPendingRequests[id];
            if (request) {
                delete this.mcpPendingRequests[id];
                if (error) {
                    request.reject(new Error(error.message));
                } else {
                    request.resolve(result);
                }
                return;
            }
        }

        if (!this.bridge) {
            if (json.type !== 'goodbye') {
                this.sendMqttMessage(JSON.stringify({ type: 'goodbye', session_id: json.session_id }));
            }
            return;
        }

        if (json.type === 'goodbye') {
            if (this.bridge) {
                this.bridge.deviceSaidGoodbye = true;
                this.bridge.close();
            }
            this.bridge = null;
            return;
        }

        if (json.type === 'udp_timeout' ||
            json.type === 'udp_probe_timeout' ||
            json.type === 'udp_probe_auth_error') {
            console.log(`设备 ${this.clientId} 报告 UDP 异常(${json.type})，重置会话`);
            if (this.bridge) {
                this.bridge.close();
            }
            this.bridge = null;
            return;
        }

        this.bridge.sendJson(json);
    }

    onUdpMessage(rinfo, message, payloadLength, timestamp, sequence) {
        // 检查是否在通话桥接中 - 优先于bridge检查
        if (this.server.callManager.isInCall(this.macAddress)) {
            const peerConn = this.server.callManager.getPeerConnection(this.macAddress);
            const header = message.slice(0, 16);
            const encryptedPayload = message.slice(16, 16 + payloadLength);

            try {
                // 统一解密
                const decipher = crypto.createDecipheriv(this.udp.encryption, this.udp.key, header);
                const payload = Buffer.concat([decipher.update(encryptedPayload), decipher.final()]);

                // 发送给通话对方或 pending 回声（发给自己）
                const targetConn = (peerConn && peerConn.udp?.key && peerConn.udp?.remoteAddress) ? peerConn : this;
                if (targetConn === this) {
                    // pending 回声：发送OPUS静音帧
                    const silentPayload = generateOpusSilenceFrame();
                    if (silentPayload) {
                        this.sendUdpEncrypted(targetConn, silentPayload);
                    }
                } else {
                    this.sendUdpEncrypted(targetConn, payload);
                }
                return;
            } catch (e) {
                console.error(`通话处理失败: ${e.message}`);
            }
            return;
        }

        if (!this.bridge) {
            return;
        }
        const remote = this.udp.remoteAddress;
        if (!remote || remote.address !== rinfo.address || remote.port !== rinfo.port) {
            this.udp.remoteAddress = { address: rinfo.address, port: rinfo.port };
        }
        // 序号过滤：uint32 回绕安全，首包豁免
        if (this.udp.hasRemoteSequence && !isNewerSequence(sequence, this.udp.remoteSequence)) {
            return;
        }

        // 处理加密数据
        const header = message.slice(0, 16);
        const encryptedPayload = message.slice(16, 16 + payloadLength);

        try {
            const cipher = crypto.createDecipheriv(this.udp.encryption, this.udp.key, header);
            const payload = Buffer.concat([cipher.update(encryptedPayload), cipher.final()]);

            console.log(`收到UDP音频数据从${this.clientId}转发到WebSocket，长度: ${payload.length}, 时间戳: ${timestamp}, 序列号: ${sequence}`);
            this.bridge.sendAudio(payload, timestamp);
            this.udp.remoteSequence = sequence;
            this.udp.hasRemoteSequence = true;
        } catch (decryptionError) {
            console.error(`UDP 解密失败: ${decryptionError.message}`, {
                sequence: sequence,
                expectedSequence: this.udp.remoteSequence + 1,
                payloadLength: payloadLength,
                remoteAddress: rinfo.address,
                remotePort: rinfo.port
            });
            return;
        }
    }

    // 加密并发送 UDP 消息（targetConn 为对方连接时发给对方，为 this 时发给自己）
    sendUdpEncrypted(targetConn, payload) {
        const seq = ++targetConn.udp.localSequence;
        targetConn.headerBuffer.writeUInt8(1, 0);
        targetConn.headerBuffer.writeUInt8(0, 1);
        targetConn.headerBuffer.writeUInt16BE(payload.length, 2);
        targetConn.headerBuffer.writeUInt32BE(targetConn.connectionId, 4);
        targetConn.headerBuffer.writeUInt32BE(0, 8);
        targetConn.headerBuffer.writeUInt32BE(seq, 12);

        const cipher = crypto.createCipheriv(targetConn.udp.encryption, targetConn.udp.key, targetConn.headerBuffer);
        const encrypted = Buffer.concat([cipher.update(payload), cipher.final()]);
        this.server.sendUdpMessage(Buffer.concat([targetConn.headerBuffer, encrypted]), targetConn.udp.remoteAddress);
    }

    isAlive() {
        return this.bridge && this.bridge.isAlive();
    }

    // Cache device tools to MQTTConnection
    async initializeDeviceTools() {
        this.mcpRequestId = 10000;
        this.mcpPendingRequests = {};
        this.mcpCachedTools = [];

        try {
            const mcpClient = configManager.get('mcp_client') || {};
            const capabilities = mcpClient.capabilities || {};
            const clientInfo = mcpClient.client_info || {
                name: 'xiaozhi-mqtt-client',
                version: '1.0.0'
            };
            this.mcpCachedInitialize = await this.sendMcpRequest('initialize', {
                protocolVersion: '2024-11-05',
                capabilities,
                clientInfo
            });
            this.sendMqttMessage(JSON.stringify({
                type: 'mcp',
                payload: { jsonrpc: '2.0', method: 'notifications/initialized' }
            }));

            // list tools
            let cursor = undefined;
            const maxToolsCount = configManager.get('mcp_client.max_tools_count') || 32;
            do {
                const { tools, nextCursor } = await this.sendMcpRequest('tools/list', { cursor });
                if (tools.length === 0 || (this.mcpCachedTools.length + tools.length) > maxToolsCount) {
                    break;
                }
                this.mcpCachedTools = this.mcpCachedTools.concat(tools);
                cursor = nextCursor;
            } while (cursor !== undefined);
            debug('初始化设备工具成功:', this.mcpCachedTools);
        } catch (error) {
            debug("Error initializing device tools", error);
        }
    }

    sendMcpRequest(method, params, timeout = 10000) {
        const id = this.mcpRequestId++;
        return new Promise((resolve, reject) => {
            // 设置超时定时器
            const timer = setTimeout(() => {
                if (this.mcpPendingRequests[id]) {
                    delete this.mcpPendingRequests[id];
                    reject(new Error('timeout'));
                }
            }, timeout);

            this.mcpPendingRequests[id] = {
                resolve: (value) => {
                    clearTimeout(timer);
                    resolve(value);
                },
                reject: (error) => {
                    clearTimeout(timer);
                    reject(error);
                }
            };
            this.sendMqttMessage(JSON.stringify({
                type: 'mcp',
                payload: { jsonrpc: '2.0', method, id, params }
            }));
        });
    }

    onMcpMessageFromBridge(message) {
        const { method, id, params } = message.payload;
        if (method === 'initialize') {
            this.bridge.sendJson({
                type: 'mcp',
                payload: { jsonrpc: '2.0', id, result: this.mcpCachedInitialize }
            });
        } else if (method === 'tools/list') {
            this.bridge.sendJson({
                type: 'mcp',
                payload: { jsonrpc: '2.0', id, result: { tools: this.mcpCachedTools } }
            });
        } else if (method === 'notifications/initialized') {
            // do nothing
        }
    }
}

class MQTTServer {
    constructor() {
        this.mqttPort = parseInt(process.env.MQTT_PORT) || 1883;
        this.udpPort = parseInt(process.env.UDP_PORT) || this.mqttPort;
        this.publicIp = process.env.PUBLIC_IP || 'mqtt.xiaozhi.me';
        this.connections = new Map(); // connectionId -> MQTTConnection
        this.clientIdMap = new Map(); // clientId -> MQTTConnection
        // connectionId 兼作 UDP 探测包 SSRC
        this.idAllocator = new ConnectionIdAllocator();
        this.keepAliveTimer = null;
        this.keepAliveCheckInterval = 1000; // 默认每1秒检查一次

        this.headerBuffer = Buffer.alloc(16);

        // 初始化通话管理器
        this.callManager = new CallManager();
        this.callManager.getConnectionByMac = (mac) => this.getConnectionByMac(mac);
    }

    generateNewConnectionId() {
        return this.idAllocator.allocate();
    }

    start() {
        this.mqttServer = net.createServer((socket) => {
            const connectionId = this.generateNewConnectionId();
            debug(`新客户端连接: ${connectionId}`);
            new MQTTConnection(socket, connectionId, this);
        });

        this.mqttServer.listen(this.mqttPort, () => {
            console.warn(`MQTT 服务器正在监听端口 ${this.mqttPort}`);
        });


        this.udpServer = dgram.createSocket('udp4');
        this.udpServer.on('message', this.onUdpMessage.bind(this));
        this.udpServer.on('error', err => {
            console.error('UDP 错误', err);
            // 仅绑定失败时退出
            if (err.code === 'EADDRINUSE' || err.code === 'EACCES') {
                setTimeout(() => { process.exit(1); }, 1000);
            }
        });
        this.udpServer.bind(this.udpPort, () => {
            console.warn(`UDP 服务器正在监听 ${this.publicIp}:${this.udpPort}`);
        });

        // 启动全局心跳检查定时器
        this.setupKeepAliveTimer();
    }

    /**
     * 设置全局心跳检查定时器
     */
    setupKeepAliveTimer() {
        // 清除现有定时器
        this.clearKeepAliveTimer();
        this.lastConnectionCount = 0;
        this.lastActiveConnectionCount = 0;

        // 设置新的定时器
        this.keepAliveTimer = setInterval(() => {
            // 检查所有连接的心跳状态
            for (const connection of this.connections.values()) {
                connection.checkKeepAlive();
            }

            // 清理超时的pending通话
            const cleanedCalls = this.callManager.cleanupTimeoutCalls(60000);
            for (const { mac, peerMac } of cleanedCalls) {
                const conn = this.getConnectionByMac(mac);
                if (conn) {
                    conn.sendMqttMessage(JSON.stringify({ type: 'goodbye', session_id: conn.udp.session_id }));
                    console.log(`已发送超时goodbye给 ${mac}`);
                }
            }

            const activeCount = Array.from(this.connections.values()).filter(connection => connection.isAlive()).length;
            if (activeCount !== this.lastActiveConnectionCount || this.connections.size !== this.lastConnectionCount) {
                console.log(`连接数: ${this.connections.size}, 活跃数: ${activeCount}`);
                this.lastActiveConnectionCount = activeCount;
                this.lastConnectionCount = this.connections.size;
            }

            // 探活健康巡检与周期性摘要
            for (const connection of this.connections.values()) {
                this.checkProbeHealth(connection);
            }
            this.probeSummaryTick = (this.probeSummaryTick || 0) + 1;
            if (this.probeSummaryTick >= PROBE_SUMMARY_INTERVAL) {
                this.probeSummaryTick = 0;
                this.logProbeSummary();
            }
        }, this.keepAliveCheckInterval);
    }

    /** 该连接是否纳入探活巡检 */
    isProbeMonitored(connection) {
        if (!connection.udp.probeEnabled) return false;
        return connection.isAlive() || this.callManager.isInCall(connection.macAddress);
    }

    /** 探活巡检：缺失/中断各告警一次，恢复时清除 */
    checkProbeHealth(connection) {
        const udp = connection.udp;
        if (!this.isProbeMonitored(connection)) return;

        const now = Date.now();
        if (!udp.probeCount) {
            if (!udp.probeWarnedNoPing && now - udp.startTime > PROBE_FIRST_PING_GRACE_MS) {
                udp.probeWarnedNoPing = true;
                console.warn(`UDP 探活未收到 PING: ${connection.clientId} (会话已 ${Math.round((now - udp.startTime) / 1000)}s，检查 UDP 端口与防火墙)`);
            }
            return;
        }

        if (now - udp.probeLastAt > PROBE_STALE_MS) {
            if (!udp.probeWarnedStale) {
                udp.probeWarnedStale = true;
                console.warn(`UDP 探活中断: ${connection.clientId} 已 ${Math.round((now - udp.probeLastAt) / 1000)}s 无新 PING (seq=${udp.probeSeq})`);
            }
        } else if (udp.probeWarnedStale) {
            udp.probeWarnedStale = false;
            debug(`UDP 探活恢复: ${connection.clientId} seq=${udp.probeSeq}`);
        }
    }

    /** 周期打印已协商会话的探测摘要 */
    logProbeSummary() {
        const sessions = Array.from(this.connections.values())
            .filter(connection => this.isProbeMonitored(connection));
        if (!sessions.length) return;

        const now = Date.now();
        const detail = sessions.map(connection => {
            const udp = connection.udp;
            if (!udp.probeCount) return `${connection.clientId}=无PING`;
            return `${connection.clientId}=seq${udp.probeSeq}/${Math.round((now - udp.probeLastAt) / 1000)}s前`;
        });
        debug(`UDP 探活: ${detail.join(', ')}`);
    }

    /**
     * 清除心跳检查定时器
     */
    clearKeepAliveTimer() {
        if (this.keepAliveTimer) {
            clearInterval(this.keepAliveTimer);
            this.keepAliveTimer = null;
        }
    }

    addConnection(connection) {
        // 检查是否已存在相同 clientId 的连接
        for (const [key, value] of this.connections.entries()) {
            if (value.clientId === connection.clientId) {
                debug(`${connection.clientId} 已存在连接，关闭旧连接`);
                value.close();
            }
        }
        this.connections.set(connection.connectionId, connection);

        // 添加到索引映射中
        if (connection.clientId) {
            this.clientIdMap.set(connection.clientId, connection);
        }
    }

    removeConnection(connection) {
        debug(`关闭连接: ${connection.connectionId}`);

        // 清理设备通话状态并通知对方
        if (connection.macAddress) {
            const peerConn = this.callManager.getPeerConnection(connection.macAddress);
            // 必须先获取session_id，再调用clearDevice（因为clearDevice会删除callSessionIds）
            const peerSessionId = peerConn ? this.callManager.getCallSessionId(peerConn.macAddress) : null;
            this.callManager.clearDevice(connection.macAddress);
            // 通知对方通话结束（使用对端的session_id）
            if (peerConn && peerSessionId) {
                peerConn.sendMqttMessage(JSON.stringify({ type: 'goodbye', session_id: peerSessionId }));
            }
        }

        if (this.connections.has(connection.connectionId)) {
            this.connections.delete(connection.connectionId);
        }

        // 释放 SSRC 占用
        this.idAllocator.release(connection.connectionId);

        if (connection.clientId && this.clientIdMap.has(connection.clientId)) {
            if (this.clientIdMap.get(connection.clientId).connectionId === connection.connectionId) {
                this.clientIdMap.delete(connection.clientId);
            }
        }
    }

    sendUdpMessage(message, remoteAddress) {
        if (!this.udpServer || !remoteAddress) return;
        this.udpServer.send(message, remoteAddress.port, remoteAddress.address, (err) => {
            if (err) debug('UDP 发送失败:', err.message, remoteAddress);
        });
    }

    /** udp_probe 是否开放（配置 udp_probe.enabled，缺省开启） */
    isProbeEnabled() {
        const probeConfig = configManager.get('udp_probe');
        if (!probeConfig) return true;
        return probeConfig.enabled !== false;
    }

    /** 解析 hello.features.udp_probe，返回 {ok, enabled, reason} */
    resolveProbeCapability(features) {
        // features 存在时必须是对象（null/数组/其他类型均为协商错误，见协议 §2 规则 3）
        if (features !== undefined && (features === null || typeof features !== 'object' || Array.isArray(features))) {
            return { ok: false, reason: 'features 必须是对象' };
        }
        const declared = features === undefined ? undefined : features.udp_probe;
        if (declared !== undefined && typeof declared !== 'boolean') {
            return { ok: false, reason: 'features.udp_probe 必须是布尔值' };
        }
        return { ok: true, enabled: this.isProbeEnabled() && declared === true };
    }

    /** 应答 PING(0x02)：校验固定字段与 HMAC 后回 PONG(0x03) */
    handleProbePacket(message, rinfo) {
        if (!this.isProbeEnabled()) return;

        const ssrc = message.readUInt32BE(4);
        const connection = this.connections.get(ssrc);
        if (!connection) return;
        const udp = connection.udp;
        // probeEnabled 为 true 蕴含 hello 已完成、key 已生成
        if (!udp.probeEnabled) return;

        const result = buildPong(udp.key, message);
        if (!result) {
            debug(`UDP 探活包校验失败: ${connection.clientId}`);
            return;
        }

        this.udpServer.send(result.pong, rinfo.port, rinfo.address, (err) => {
            if (err) debug('PONG 发送失败:', err.message);
        });

        // 不改写已有音频绑定
        if (!udp.remoteAddress) {
            udp.remoteAddress = { address: rinfo.address, port: rinfo.port };
        }
        udp.probeSeq = result.header.probeSeq;
        udp.probeLastAt = Date.now();
        udp.probeCount = (udp.probeCount || 0) + 1;
        if (!udp.probeLogged) {
            udp.probeLogged = true;
            debug(`UDP 探活通道已建立: ${connection.clientId} <- ${rinfo.address}:${rinfo.port} (session=${udp.session_id})`);
        }
    }

    onUdpMessage(message, rinfo) {
        // message format: [type: 1u, flag: 1u, payloadLength: 2u, cookie: 4u, timestamp: 4u, sequence: 4u, payload: n]
        if (message.length < 16) {
            console.warn('收到不完整的 UDP Header', rinfo);
            return;
        }

        try {
            const type = message.readUInt8(0);
            if (type === UDP_TYPE_PROBE_PING) {
                this.handleProbePacket(message, rinfo);
                return;
            }
            if (type !== UDP_TYPE_AUDIO) return;

            const payloadLength = message.readUInt16BE(2);
            if (message.length < 16 + payloadLength) return;

            const connectionId = message.readUInt32BE(4);
            const connection = this.connections.get(connectionId);
            if (!connection) return;

            const timestamp = message.readUInt32BE(8);
            const sequence = message.readUInt32BE(12);

            connection.onUdpMessage(rinfo, message, payloadLength, timestamp, sequence);
        } catch (error) {
            console.error('UDP 消息处理错误:', error);
        }
    }

    /**
     * 停止服务器
     */
    async stop() {
        if (this.stopping) {
            return;
        }
        this.stopping = true;
        // 清除心跳检查定时器
        this.clearKeepAliveTimer();

        if (this.connections.size > 0) {
            console.warn(`等待 ${this.connections.size} 个连接关闭`);
            for (const connection of this.connections.values()) {
                connection.close();
            }
            await new Promise(resolve => setTimeout(resolve, 300));
            debug('等待连接关闭完成');
            this.connections.clear();
        }

        if (this.udpServer) {
            this.udpServer.close();
            this.udpServer = null;
            console.warn('UDP 服务器已停止');
        }

        // 关闭MQTT服务器
        if (this.mqttServer) {
            this.mqttServer.close();
            this.mqttServer = null;
            console.warn('MQTT 服务器已停止');
        }

        process.exit(0);
    }

    // 通过clientId查找连接
    getConnectionById(clientId) {
        if (this.clientIdMap.has(clientId)) {
            return this.clientIdMap.get(clientId);
        }
        for (const connection of this.connections.values()) {
            if (connection.clientId && connection.clientId == clientId) {
                this.clientIdMap.set(connection.clientId, connection);
                return connection;
            }
        }
        return null;
    }

    // 通过MAC地址查找连接
    getConnectionByMac(mac) {
        const normalizedMac = mac?.toLowerCase();
        for (const connection of this.connections.values()) {
            if (connection.macAddress && connection.macAddress.toLowerCase() === normalizedMac) {
                return connection;
            }
        }
        return null;
    }

    // 通过groupId查找连接
    getConnectionsByGroupId(groupId) {
        const connections = [];
        for (const connection of this.connections.values()) {
            if (connection.groupId === groupId) {
                connections.push(connection);
            }
        }
        return connections;
    }
}

// 创建并启动服务器
const server = new MQTTServer();
server.start();
process.on('SIGINT', () => {
    console.warn('收到 SIGINT 信号，开始关闭');
    server.stop();
});

// 添加管理API服务，用于向设备下发指令并获取响应
const express = require('express');
const app = express();
const adminPort = process.env.API_PORT || 8007;

app.use(express.json());

// 计算当天的令牌的辅助函数
function calculateDailyToken() {
    try {
        // 获取当前日期（yyyy-MM-dd格式）
        const now = new Date();
        const year = now.getFullYear();
        const month = String(now.getMonth() + 1).padStart(2, '0');
        const day = String(now.getDate()).padStart(2, '0');
        const currentDate = `${year}-${month}-${day}`;

        // 从环境变量获取签名密钥
        const signatureKey = process.env.MQTT_SIGNATURE_KEY;

        // 计算令牌
        const tokenString = currentDate + signatureKey;
        return crypto.createHash('sha256').update(tokenString).digest('hex');
    } catch (error) {
        console.error('计算令牌失败:', error);
        throw error;
    }
}

// 验证Authorization头的中间件
function authenticateRequest(req, res, next) {
    try {
        // 获取Authorization头
        const authHeader = req.headers.authorization;

        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: '未提供有效的Authorization头' });
        }

        // 提取token
        const token = authHeader.split(' ')[1];

        // 计算预期的token
        const expectedToken = calculateDailyToken();

        // 验证token
        if (token !== expectedToken) {
            return res.status(401).json({ error: '无效的授权令牌' });
        }

        // 验证通过，继续处理请求
        next();
    } catch (error) {
        res.status(401).json({ error: '授权验证失败' });
    }
}

// 设备指令下发API - 支持MCP指令、notify异步语音通知并返回设备响应
app.post('/api/commands/:clientId', authenticateRequest, async (req, res) => {
    try {
        const { clientId } = req.params;
        const command = req.body;
        const targetConnection = server.getConnectionById(clientId);
        if (!targetConnection) {
            return res.status(500).json({ success: false, error: '设备未连接' });
        }

        // 处理MCP类型的命令
        if (command.type === 'mcp' && command.payload) {
            const { method, params } = command.payload;
            try {
                const result = await targetConnection.sendMcpRequest(method, params, 5000);
                res.json({
                    success: true,
                    data: result
                });
            } catch (error) {
                res.status(500).json({
                    success: false,
                    error: error.message
                });
            }
        } else if (command.type === 'notify') {
            // 处理 notify 异步语音通知命令（协议见 78/xiaozhi-esp32 docs/notify.md）
            // 设备仅在 Idle 状态接受该消息：直接播放 audio_url 指向的单声道 Ogg Opus 音频并同步显示字幕，
            // 不打开 UDP 音频通道、不启用麦克风，播完自动回到 Idle
            const { audio_url, subtitles } = command;
            if (!audio_url || typeof audio_url !== 'string' || !/^https?:\/\//i.test(audio_url)) {
                return res.status(400).json({ success: false, error: 'notify 消息必须包含合法的 audio_url（http/https 地址，指向单声道 Ogg Opus 音频）' });
            }
            if (subtitles !== undefined) {
                const subtitlesValid = Array.isArray(subtitles) && subtitles.every(item =>
                    item && typeof item === 'object' && !Array.isArray(item) &&
                    typeof item.start_ms === 'number' && Number.isFinite(item.start_ms) && item.start_ms >= 0 &&
                    typeof item.text === 'string'
                );
                if (!subtitlesValid) {
                    return res.status(400).json({ success: false, error: 'subtitles 必须是 [{start_ms: number, text: string}] 数组' });
                }
            }
            const notifyMessage = { type: 'notify', audio_url };
            if (subtitles !== undefined) {
                notifyMessage.subtitles = subtitles;
            }
            targetConnection.sendMqttMessage(JSON.stringify(notifyMessage));
            console.log(`已下发 notify 消息到 ${clientId}: ${audio_url}`);
            res.json({
                success: true,
                data: { message: 'notify 消息已下发' }
            });
        } else {
            res.status(500).json({ success: false, error: '指令类型无效' });
        }
    } catch (error) {
        console.error('处理指令下发错误:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// 获取指定设备在线状态的API
app.post('/api/devices/status', authenticateRequest, (req, res) => {
    try {
        const { clientIds } = req.body;

        // 验证参数
        if (!clientIds || !Array.isArray(clientIds)) {
            return res.status(400).json({ error: 'clientIds必须是一个数组' });
        }

        // 构建设备状态map
        const deviceStatusMap = {};
        clientIds.forEach(clientId => {
            const connection = server.getConnectionById(clientId);
            deviceStatusMap[clientId] = {
                isAlive: connection ? connection.isAlive() : false,
                exists: !!connection,
                // udp_probe 观测字段
                udp: connection ? {
                    probeEnabled: connection.udp.probeEnabled,
                    probeLastAt: connection.udp.probeLastAt,
                    probeSeq: connection.udp.probeSeq,
                    probeCount: connection.udp.probeCount,
                    remoteEndpoint: connection.udp.remoteAddress
                        ? `${connection.udp.remoteAddress.address}:${connection.udp.remoteAddress.port}`
                        : null
                } : null
            };
        });

        res.json(deviceStatusMap);
    } catch (error) {
        console.error('处理设备状态查询错误:', error);
        res.status(500).json({ error: error.message });
    }
});

// ========== 通话管理 API ==========

// 发起通话请求（服务端调用）
app.post('/api/call/request', authenticateRequest, (req, res) => {
    try {
        const { caller_mac, target_mac, caller_nickname } = req.body;

        if (!caller_mac || !target_mac) {
            return res.status(400).json({ error: '缺少必要参数: caller_mac, target_mac' });
        }

        // 先检查被叫方是否在线
        const targetConn = server.getConnectionByMac(target_mac);
        if (!targetConn) {
            return res.json({
                status: 'offline',
                message: '对方设备不在线，请稍后重试'
            });
        }

        // 在线才发起呼叫
        const result = server.callManager.requestCall(caller_mac, target_mac, caller_nickname);

        // 通话请求成功，断开设备的 bridge，让设备进入通话模式
        if (result.status === 'bridged' || result.status === 'pending') {
            const callerConn = server.getConnectionByMac(caller_mac);
            // 必须在断开bridge前记录session_id，因为断开后device会进入通话模式，session_id会变化
            const callerSessionId = callerConn?.udp?.session_id;
            if (callerConn?.bridge) {
                callerConn.bridge.close();
                callerConn.bridge = null;
                console.log(`通话请求成功，已断开设备 ${caller_mac} 的 bridge`);
            }
            // 记录主叫方进入通话模式前的session_id（bridge模式的session）
            if (callerSessionId) {
                server.callManager.setCallSessionId(caller_mac, callerSessionId);
            }
        }

        // 如果是双向匹配建立桥接，被叫方也已经进入了通话模式，需要记录被叫方的session_id
        if (result.status === 'bridged' && result.peerMac) {
            const targetConn = server.getConnectionByMac(target_mac);
            if (targetConn?.udp?.session_id) {
                server.callManager.setCallSessionId(target_mac, targetConn.udp.session_id);
            }
        }

        if (result.status === 'pending') {
            // 远程唤醒被叫方
            const wakeupMessage = {
                type: 'mcp',
                payload: {
                    jsonrpc: '2.0',
                    id: 9999,
                    method: 'tools/call',
                    params: {
                        name: 'self.remote_wakeup',
                        arguments: {
                            reason: `[device_call]您收到来自${caller_nickname || '未知'}的来电，是否接听？`,
                            action: 'listen'
                        }
                    }
                }
            };
            targetConn.sendMqttMessage(JSON.stringify(wakeupMessage));
            console.log(`已发送远程唤醒给 ${target_mac}: 来自${caller_nickname}的来电`);
        }

        res.json({
            status: result.status,
            message: result.message
        });
    } catch (error) {
        console.error('处理通话请求错误:', error);
        res.status(500).json({ status: 'error', message: error.message });
    }
});

// 接听通话请求（被叫方调用）
app.post('/api/call/accept', authenticateRequest, (req, res) => {
    try {
        const { mac } = req.body;

        if (!mac) {
            return res.status(400).json({ error: '缺少必要参数: mac' });
        }

        const result = server.callManager.joinCall(mac);

        if (result.status === 'bridged') {
            // 获取对方的连接并通知对方通话已建立
            const peerMac = result.peerMac;
            const peerConn = server.getConnectionByMac(peerMac);
            if (peerConn) {
                peerConn.sendMqttMessage(JSON.stringify({ type: 'call_accepted', from: mac }));
            }
            // 断开设备的 bridge，让设备进入通话模式
            const calleeConn = server.getConnectionByMac(mac);
            // 必须在断开bridge前记录session_id，因为断开后device会进入通话模式，session_id会变化
            const calleeSessionId = calleeConn?.udp?.session_id;
            const peerSessionId = peerConn?.udp?.session_id;
            if (calleeConn?.bridge) {
                calleeConn.bridge.close();
                calleeConn.bridge = null;
                console.log(`通话接听成功，已断开设备 ${mac} 的 bridge`);
            }
            console.log(`通话已建立: ${mac} <-> ${peerMac}`);

            // 记录进入通话模式前的session_id（bridge模式的session）
            if (calleeSessionId) {
                server.callManager.setCallSessionId(mac, calleeSessionId);
            }
            if (peerSessionId) {
                server.callManager.setCallSessionId(peerMac, peerSessionId);
            }
        }

        res.json(result);
    } catch (error) {
        console.error('处理接听请求错误:', error);
        res.status(500).json({ status: 'error', message: error.message });
    }
});

// 计算并打印当天的临时密钥
function calculateAndPrintDailyToken() {
    try {
        // 调用共享的辅助函数计算令牌
        const dailyToken = calculateDailyToken();

        // 打印令牌信息
        console.log('API今日临时密钥: Authorization: Bearer ' + dailyToken);
        return dailyToken;
    } catch (error) {
        console.error('计算临时密钥失败:', error);
    }
}

// 验证MQTT_SIGNATURE_KEY的密码复杂度
function validateSignatureKeyComplexity() {
    const signatureKey = process.env.MQTT_SIGNATURE_KEY;

    if (!signatureKey) {
        console.error('无法启动管理API服务: 未设置MQTT_SIGNATURE_KEY环境变量');
        return false;
    }

    // 检查长度是否大于等于8位
    if (signatureKey.length < 8) {
        console.error('无法启动管理API服务: MQTT_SIGNATURE_KEY长度必须大于等于8位');
        return false;
    }

    // 检查是否包含大写字母
    if (!/[A-Z]/.test(signatureKey)) {
        console.error('无法启动管理API服务: MQTT_SIGNATURE_KEY必须包含至少一个大写字母');
        return false;
    }

    // 检查是否包含小写字母
    if (!/[a-z]/.test(signatureKey)) {
        console.error('无法启动管理API服务: MQTT_SIGNATURE_KEY必须包含至少一个小写字母');
        return false;
    }

    // 检查是否包含不允许的字符串
    const forbiddenStrings = ['test', '1234', 'admin', 'password', 'qwerty', 'xiaozhi'];
    for (const forbidden of forbiddenStrings) {
        if (signatureKey.toLowerCase().includes(forbidden)) {
            console.error(`无法启动管理API服务: MQTT_SIGNATURE_KEY不能包含'${forbidden}'弱密码，请更换后重启本服务`);
            return false;
        }
    }

    return true;
}

// 启动管理API服务
if (validateSignatureKeyComplexity()) {
    app.listen(adminPort, () => {
        console.log(`管理API服务启动在端口 ${adminPort}`);
        // 计算并打印当天的临时密钥
        calculateAndPrintDailyToken();
    });
}

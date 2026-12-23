const PROTOCOL_LABELS = { vmess: 'VMess', vless: 'VLESS', trojan: 'Trojan', hysteria2: 'Hysteria2', ss: 'SS' };

function generateTag(protocol, enableCustomTag, customTagName) {
    if (enableCustomTag && customTagName) {
        const count = (window[protocol + 'Count'] || 0) + 1;
        window[protocol + 'Count'] = count;
        return `${protocol}-${customTagName}-${count}`;
    }
    return `${protocol}-${Math.random().toString(16).slice(2, 10)}`;
}

function uniqueNames(nodes) {
    const used = new Set(['direct', 'DIRECT', 'REJECT']);
    nodes.forEach(node => {
        const base = node.name || PROTOCOL_LABELS[node.proto];
        let name = base;
        for (let i = 2; used.has(name); i++) name = `${base} ${i}`;
        used.add(name);
        node.name = name;
    });
    return nodes;
}

function echDomain(ech) {
    return ech.includes('://') ? ech.split('+').length > 1 ? ech.split('+')[0] : '' : null;
}

function echQuery(domain) {
    return domain ? `${domain}+https://1.1.1.1/dns-query` : '';
}

function nodeToSingbox(node) {
    if (node.net === 'xhttp' || node.net === 'http' || node.encryption) return null;
    if (node.net && !['tcp', 'ws', 'grpc', 'httpupgrade', 'http2'].includes(node.net)) return null;
    if (!isUsable(node)) return null;
    const type = node.proto === 'ss' ? 'shadowsocks' : node.proto;
    const out = { type, tag: node.name, server: node.server, server_port: node.port };
    if (type === 'shadowsocks') {
        if (node.plugin && !['obfs', 'v2ray-plugin'].includes(node.plugin)) return null;
        Object.assign(out, { method: node.method, password: node.password });
        if (node.plugin) Object.assign(out, { plugin: node.plugin === 'obfs' ? 'obfs-local' : node.plugin, plugin_opts: node.pluginOpts });
        return out;
    }
    if (type === 'vmess') Object.assign(out, { uuid: node.uuid, security: node.security, alter_id: node.alterId });
    if (type === 'vless') {
        out.uuid = node.uuid;
        if (node.flow) out.flow = 'xtls-rprx-vision';
        if (node.packetEncoding) out.packet_encoding = node.packetEncoding;
    }
    if (type === 'trojan') out.password = node.password;
    if (type === 'hysteria2') {
        if (node.obfs && !['salamander', 'gecko'].includes(node.obfs)) return null;
        out.password = node.password;
        if (node.obfs) out.obfs = { type: node.obfs, password: node.obfsPassword };
        if (node.ports) {
            delete out.server_port;
            out.server_ports = node.ports.split(',').map(p => p.includes('-') ? p.replace('-', ':') : `${p}:${p}`);
        }
    }
    const hostHeader = node.host || node.sni;
    if (node.net === 'ws') {
        out.transport = { type: 'ws', path: node.path || '/' };
        if (hostHeader) out.transport.headers = { Host: hostHeader };
        if (node.ed) Object.assign(out.transport, { max_early_data: node.ed, early_data_header_name: 'Sec-WebSocket-Protocol' });
    } else if (node.net === 'httpupgrade') {
        out.transport = { type: 'httpupgrade', path: node.path || '/' };
        if (hostHeader) out.transport.host = hostHeader;
    } else if (node.net === 'grpc') {
        out.transport = { type: 'grpc', service_name: node.service };
    } else if (node.net === 'http2') {
        out.transport = { type: 'http', path: node.path || '/' };
        if (node.host) out.transport.host = toList(node.host);
    }
    if (!node.tls) return out;
    const tls = { enabled: true, server_name: node.sni || node.host || node.server, insecure: !!node.insecure };
    if (node.alpn?.length) tls.alpn = node.alpn;
    else if (type !== 'hysteria2' && ['tcp', 'ws', 'httpupgrade'].includes(node.net)) tls.alpn = ['http/1.1'];
    if (type !== 'hysteria2') tls.utls = { enabled: true, fingerprint: fingerprint(node.fp) };
    if (node.reality) {
        tls.reality = { enabled: true, public_key: node.pbk };
        if (node.sid) tls.reality.short_id = node.sid;
    }
    if (node.ech) {
        const domain = echDomain(node.ech);
        tls.ech = { enabled: true };
        if (domain === null) tls.ech.config = ['-----BEGIN ECH CONFIGS-----', node.ech, '-----END ECH CONFIGS-----'];
        else if (domain) tls.ech.query_server_name = domain;
    }
    out.tls = tls;
    return out;
}

function nodeToClash(node) {
    const net = node.net || 'tcp';
    if (!['tcp', 'ws', 'grpc', 'httpupgrade', 'http2', 'http', 'xhttp'].includes(net)) return null;
    if (net === 'xhttp' && node.proto !== 'vless') return null;
    if ((net === 'http' || net === 'http2') && node.proto === 'trojan') return null;
    if (!isUsable(node)) return null;
    if (net === 'xhttp' && (node.extra || '').includes('downloadSettings')) return null;
    const out = { name: node.name, type: node.proto, server: node.server, port: node.port };
    if (node.proto === 'ss') {
        if (node.plugin && !['obfs', 'v2ray-plugin'].includes(node.plugin)) return null;
        Object.assign(out, { cipher: node.method, password: node.password });
        if (node.plugin) {
            const opts = Object.fromEntries(node.pluginOpts.split(';').filter(Boolean).map(o => o.split('=')));
            out.plugin = node.plugin;
            out['plugin-opts'] = node.plugin === 'obfs'
                ? { mode: opts.obfs || 'http', host: opts['obfs-host'] || '' }
                : { mode: opts.mode || 'websocket', host: opts.host || '', path: opts.path || '/', tls: 'tls' in opts };
        }
        return out;
    }
    if (node.proto === 'hysteria2') {
        if (node.obfs && !['salamander', 'gecko'].includes(node.obfs)) return null;
        out.password = node.password;
        if (node.ports) out.ports = node.ports;
        if (node.obfs) Object.assign(out, { obfs: node.obfs, 'obfs-password': node.obfsPassword });
        out.sni = node.sni || node.server;
    } else if (node.proto === 'trojan') {
        out.password = node.password;
        out.sni = node.sni || node.host || node.server;
        out['client-fingerprint'] = fingerprint(node.fp);
    } else {
        out.uuid = node.uuid;
        if (node.proto === 'vmess') Object.assign(out, { alterId: node.alterId, cipher: node.security });
        if (node.flow) out.flow = 'xtls-rprx-vision';
        if (node.encryption) out.encryption = node.encryption;
        if (node.packetEncoding) out['packet-encoding'] = node.packetEncoding;
        if (node.tls) Object.assign(out, { tls: true, servername: node.sni || node.host || node.server, 'client-fingerprint': fingerprint(node.fp) });
    }
    if (node.tls) {
        out['skip-cert-verify'] = !!node.insecure;
        if (node.alpn?.length) out.alpn = node.alpn;
        if (node.pin) out.fingerprint = node.pin;
        if (node.reality) out['reality-opts'] = { 'public-key': node.pbk, ...(node.sid ? { 'short-id': node.sid } : {}) };
        if (node.ech) {
            const domain = echDomain(node.ech);
            out['ech-opts'] = { enable: true, ...(domain === null ? { config: node.ech } : domain ? { 'query-server-name': domain } : {}) };
        }
    }
    const host = node.host || node.sni;
    if (net === 'ws' || net === 'httpupgrade') {
        out.network = 'ws';
        const opts = { path: node.path || '/' };
        if (host) opts.headers = { Host: host };
        if (net === 'httpupgrade') {
            opts['v2ray-http-upgrade'] = true;
            if (node.ed) opts['v2ray-http-upgrade-fast-open'] = true;
        } else if (node.ed) {
            Object.assign(opts, { 'max-early-data': node.ed, 'early-data-header-name': 'Sec-WebSocket-Protocol' });
        }
        out['ws-opts'] = opts;
    } else if (net === 'grpc') {
        out.network = 'grpc';
        out['grpc-opts'] = { 'grpc-service-name': node.service };
    } else if (net === 'http2') {
        out.network = 'h2';
        out['h2-opts'] = { path: node.path || '/', ...(node.host ? { host: toList(node.host) } : {}) };
    } else if (net === 'http') {
        out.network = 'http';
        out['http-opts'] = { path: [node.path || '/'], ...(node.host ? { headers: { Host: toList(node.host) } } : {}) };
    } else if (net === 'xhttp') {
        out.network = 'xhttp';
        const opts = { path: node.path || '/' };
        if (node.host) opts.host = node.host;
        if (node.mode) opts.mode = node.mode;
        applyXhttpExtra(opts, node.extra);
        out['xhttp-opts'] = opts;
    }
    return out;
}

const XHTTP_EXTRA_KEYS = {
    noGRPCHeader: 'no-grpc-header', xPaddingBytes: 'x-padding-bytes', xPaddingObfsMode: 'x-padding-obfs-mode',
    xPaddingKey: 'x-padding-key', xPaddingHeader: 'x-padding-header', xPaddingPlacement: 'x-padding-placement',
    xPaddingMethod: 'x-padding-method', uplinkHTTPMethod: 'uplink-http-method', sessionIDPlacement: 'session-placement',
    sessionIDKey: 'session-key', seqPlacement: 'seq-placement', seqKey: 'seq-key',
    uplinkDataPlacement: 'uplink-data-placement', uplinkDataKey: 'uplink-data-key', uplinkChunkSize: 'uplink-chunk-size',
    scMaxEachPostBytes: 'sc-max-each-post-bytes', scMinPostsIntervalMs: 'sc-min-posts-interval-ms',
    sessionIDTable: 'session-table', sessionIDLength: 'session-length'
};

const XMUX_KEYS = {
    maxConnections: 'max-connections', maxConcurrency: 'max-concurrency', cMaxReuseTimes: 'c-max-reuse-times',
    hMaxRequestTimes: 'h-max-request-times', hMaxReusableSecs: 'h-max-reusable-secs', hKeepAlivePeriod: 'h-keep-alive-period'
};

function mapKeys(source, pairs) {
    const result = {};
    pairs.forEach(([from, to]) => {
        const value = source[from];
        if (value === undefined || value === '') return;
        result[to] = typeof value === 'number' && !['h-keep-alive-period', 'hKeepAlivePeriod'].includes(to) ? String(value) : value;
    });
    return result;
}

const SS_METHODS = ['none', 'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305'];
const FINGERPRINTS = ['chrome', 'firefox', 'edge', 'safari', '360', 'qq', 'ios', 'android', 'random', 'randomized'];
const UUID_PATTERN = /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/i;

function isUsable(node) {
    if (!(node.port > 0 && node.port < 65536)) return false;
    if ((node.proto === 'vmess' || node.proto === 'vless') && !UUID_PATTERN.test(node.uuid)) return false;
    if (node.proto === 'vless' && node.flow && !node.flow.startsWith('xtls-rprx-vision')) return false;
    if (node.reality && !(/^[A-Za-z0-9_-]{43}$/.test(node.pbk) && /^([0-9a-f]{2}){0,8}$/i.test(node.sid || ''))) return false;
    if (node.proto === 'ss') {
        const method = String(node.method).toLowerCase();
        if (!SS_METHODS.includes(method)) return false;
        if (method.startsWith('2022-')) {
            const size = method.includes('128') ? 16 : 32;
            return node.password.split(':').every(key => { try { return atob(key).length === size; } catch (e) { return false; } });
        }
    }
    return true;
}

function fingerprint(fp) {
    return FINGERPRINTS.includes(fp) ? fp : 'chrome';
}

function applyXhttpExtra(opts, extra) {
    let data;
    try { data = JSON.parse(extra); } catch (e) { return; }
    const source = { ...data, sessionIDPlacement: data.sessionIDPlacement || data.sessionPlacement, sessionIDKey: data.sessionIDKey || data.sessionKey };
    Object.assign(opts, mapKeys(source, Object.entries(XHTTP_EXTRA_KEYS)));
    if (data.headers) opts.headers = data.headers;
    const reuse = mapKeys(data.xmux || {}, Object.entries(XMUX_KEYS));
    if (Object.keys(reuse).length) opts['reuse-settings'] = reuse;
}

function xhttpExtraFromClash(opts) {
    const reverse = keys => Object.entries(keys).map(([from, to]) => [to, from]);
    const extra = mapKeys(opts, reverse(XHTTP_EXTRA_KEYS));
    if (opts.headers) extra.headers = opts.headers;
    if (opts['reuse-settings']) extra.xmux = mapKeys(opts['reuse-settings'], reverse(XMUX_KEYS));
    return Object.keys(extra).length ? JSON.stringify(extra) : '';
}

function singboxToNode(out) {
    const proto = out.type === 'shadowsocks' ? 'ss' : out.type;
    if (!PROTOCOL_LABELS[proto] || !out.server) return null;
    const tls = out.tls || {};
    const transport = out.transport || {};
    const ports = toList(out.server_ports).map(p => { const [a, b] = p.split(':'); return a === b || !b ? a : `${a}-${b}`; }).join(',');
    const header = transport.headers?.Host || transport.host || '';
    let ech = '';
    if (tls.ech?.enabled) ech = toList(tls.ech.config).filter(l => !l.startsWith('-----')).join('') || echQuery(tls.ech.query_server_name);
    return {
        proto, name: out.tag, server: out.server, port: out.server_port || parseInt(ports), ports,
        uuid: out.uuid, password: out.password, method: out.method, alterId: out.alter_id || 0,
        security: out.security || 'auto', flow: out.flow || '', packetEncoding: out.packet_encoding || '',
        plugin: out.plugin === 'obfs-local' ? 'obfs' : out.plugin || '', pluginOpts: out.plugin_opts || '',
        obfs: out.obfs?.type || '', obfsPassword: out.obfs?.password || '',
        net: transport.type === 'http' ? 'http2' : transport.type || 'tcp',
        path: transport.path || '', host: toList(header).join(','), service: transport.service_name || '',
        ed: transport.max_early_data || 0,
        tls: !!tls.enabled, sni: tls.server_name || '', alpn: toList(tls.alpn), insecure: !!tls.insecure,
        fp: tls.utls?.fingerprint || '', ech,
        reality: !!tls.reality?.enabled, pbk: tls.reality?.public_key || '', sid: tls.reality?.short_id || ''
    };
}

function clashToNode(proxy) {
    const proto = proxy.type;
    if (!PROTOCOL_LABELS[proto] || !proxy.server || !(proxy.port || proxy.ports)) return null;
    const ws = proxy['ws-opts'] || {};
    const http = proxy['http-opts'] || {};
    const h2 = proxy['h2-opts'] || {};
    const xhttp = proxy['xhttp-opts'] || {};
    let net = proxy.network || 'tcp';
    if (net === 'ws' && ws['v2ray-http-upgrade']) net = 'httpupgrade';
    if (net === 'h2') net = 'http2';
    const paths = { ws: ws.path, httpupgrade: ws.path, http: toList(http.path)[0], http2: h2.path, xhttp: xhttp.path };
    const hosts = { ws: ws.headers?.Host, httpupgrade: ws.headers?.Host, http: http.headers?.Host, http2: h2.host, xhttp: xhttp.host };
    const reality = proxy['reality-opts'];
    const pluginOpts = proxy['plugin-opts'] || {};
    return {
        proto, name: proxy.name, server: proxy.server, port: parseInt(proxy.port || proxy.ports),
        ports: proxy.ports ? String(proxy.ports).replace(/\//g, ',') : '',
        uuid: proxy.uuid, password: proxy.password || proxy.auth, method: proxy.cipher,
        alterId: parseInt(proxy.alterId || 0), security: proxy.cipher || 'auto', flow: proxy.flow || '',
        encryption: proxy.encryption === 'none' ? '' : proxy.encryption || '', packetEncoding: proxy['packet-encoding'] || '',
        plugin: proxy.plugin || '',
        pluginOpts: proxy.plugin === 'obfs'
            ? `obfs=${pluginOpts.mode || 'http'};obfs-host=${pluginOpts.host || ''}`
            : proxy.plugin ? `mode=${pluginOpts.mode || 'websocket'};host=${pluginOpts.host || ''};path=${pluginOpts.path || '/'}${pluginOpts.tls ? ';tls' : ''}` : '',
        obfs: proxy.obfs || '', obfsPassword: proxy['obfs-password'] || '',
        net, path: paths[net] || '', host: toList(hosts[net]).join(','),
        service: proxy['grpc-opts']?.['grpc-service-name'] || '', mode: xhttp.mode || '',
        extra: net === 'xhttp' ? xhttpExtraFromClash(xhttp) : '', ed: ws['max-early-data'] || 0,
        tls: proto === 'trojan' || proto === 'hysteria2' || !!proxy.tls || !!reality,
        sni: proxy.servername || proxy.sni || '', alpn: toList(proxy.alpn), insecure: !!proxy['skip-cert-verify'],
        fp: proxy['client-fingerprint'] || '', pin: proxy.fingerprint || '', ech: proxy['ech-opts']?.config || echQuery(proxy['ech-opts']?.['query-server-name']),
        reality: !!reality, pbk: reality?.['public-key'] || '', sid: reality?.['short-id'] ? String(reality['short-id']) : ''
    };
}

function encodeBase64(input) {
    return btoa(String.fromCharCode(...new TextEncoder().encode(input)));
}

function nodeToLink(node) {
    const server = node.server.includes(':') ? `[${node.server}]` : node.server;
    const hash = '#' + encodeURIComponent(node.name || node.proto);
    const params = new URLSearchParams();
    const set = (key, value) => { if (value) params.set(key, value); };
    const query = () => params.toString() ? '?' + params.toString().replace(/\+/g, '%20') : '';
    const path = node.ed ? `${node.path || '/'}${(node.path || '').includes('?') ? '&' : '?'}ed=${node.ed}` : node.path;
    if (node.proto === 'ss') {
        set('plugin', node.plugin ? [node.plugin === 'obfs' ? 'obfs-local' : node.plugin, node.pluginOpts].filter(Boolean).join(';') : '');
        const auth = node.method.startsWith('2022-')
            ? `${node.method}:${encodeURIComponent(node.password)}`
            : encodeBase64(`${node.method}:${node.password}`);
        return `ss://${auth}@${server}:${node.port}${params.toString() ? '/' : ''}${query()}${hash}`;
    }
    if (node.proto === 'vmess') {
        const net = node.net === 'http2' ? 'h2' : node.net === 'http' ? 'tcp' : node.net;
        const data = {
            v: '2', ps: node.name || 'vmess', add: node.server, port: node.port, id: node.uuid, aid: node.alterId,
            scy: node.security, net, type: node.net === 'http' ? 'http' : 'none', host: node.host || '',
            path: (node.net === 'grpc' ? node.service : path) || '', tls: node.tls ? 'tls' : '', sni: node.sni || '',
            alpn: toList(node.alpn).join(','), fp: node.fp || ''
        };
        if (node.insecure) data.insecure = '1';
        return 'vmess://' + encodeBase64(JSON.stringify(data));
    }
    if (node.proto === 'hysteria2') {
        set('sni', node.sni);
        set('alpn', toList(node.alpn).join(','));
        set('insecure', node.insecure ? '1' : '');
        set('pinSHA256', node.pin);
        set('obfs', node.obfs);
        set('obfs-password', node.obfsPassword);
        return `hysteria2://${encodeURIComponent(node.password || '')}@${server}:${node.ports || node.port}/${query()}${hash}`;
    }
    if (node.proto === 'vless') {
        params.set('encryption', node.encryption || 'none');
        set('flow', node.flow);
        set('packetEncoding', node.packetEncoding);
    }
    params.set('type', node.net === 'http' ? 'tcp' : node.net === 'http2' ? 'h2' : node.net);
    if (node.net === 'http') params.set('headerType', 'http');
    set('path', path);
    set('host', node.host);
    set('serviceName', node.service);
    set('mode', node.mode);
    set('extra', node.extra);
    params.set('security', node.reality ? 'reality' : node.tls ? 'tls' : 'none');
    if (node.tls) {
        set('sni', node.sni);
        set('alpn', toList(node.alpn).join(','));
        set('fp', node.fp);
        set('pbk', node.pbk);
        set('sid', node.sid);
        set('pcs', node.pin);
        set('ech', node.ech);
        set('allowInsecure', node.insecure ? '1' : '');
    }
    const user = node.proto === 'vless' ? node.uuid : node.password;
    return `${node.proto}://${encodeURIComponent(user)}@${server}:${node.port}${query()}${hash}`;
}
function decodeBase64(str) {
    const clean = str.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
    const binary = atob(clean + '='.repeat((4 - clean.length % 4) % 4));
    return new TextDecoder().decode(Uint8Array.from(binary, c => c.charCodeAt(0)));
}

function safeDecode(str) {
    try { return decodeURIComponent(str); } catch (e) { return str; }
}

function isTrue(value) {
    return value === true || value === 1 || value === '1' || value === 'true';
}

function toList(value) {
    if (!value) return [];
    return (Array.isArray(value) ? value : String(value).split(',')).map(v => String(v).trim()).filter(Boolean);
}

function splitLink(link) {
    const match = link.match(/^([a-z0-9+.-]+):\/\/(?:([^#?]*)@)?(\[[^\]]+\]|[^:\/?#\[\]]+)(?::([\d,\-]+))?\/?(?:\?([^#]*))?(?:#(.*))?$/i);
    if (!match) return null;
    const [, scheme, user = '', host, ports = '', query = '', name = ''] = match;
    return {
        scheme: scheme.toLowerCase(),
        user,
        server: host.replace(/^\[|\]$/g, ''),
        ports,
        params: new URLSearchParams(query.replace(/\+/g, '%2B')),
        name: safeDecode(name)
    };
}

function applyStreamParams(node, params) {
    let net = (params.get('type') || 'tcp').toLowerCase();
    if (net === 'raw') net = 'tcp';
    if (net === 'websocket') net = 'ws';
    if (net === 'splithttp') net = 'xhttp';
    if (net === 'h2') net = 'http2';
    if (net === 'tcp' && params.get('headerType') === 'http') net = 'http';
    node.net = net;
    node.path = params.get('path') || '';
    node.host = params.get('host') || '';
    node.service = params.get('serviceName') || '';
    node.mode = params.get('mode') || '';
    node.extra = params.get('extra') || '';
    const early = node.path.match(/[?&]ed=(\d+)/);
    if (early && (net === 'ws' || net === 'httpupgrade')) {
        node.ed = parseInt(early[1]);
        node.path = node.path.replace(/([?&])ed=\d+&?/, '$1').replace(/[?&]$/, '');
    }
}

function applyTlsParams(node, params, defaultTls) {
    const security = params.get('security');
    node.tls = security ? security !== 'none' : defaultTls;
    if (!node.tls) return;
    node.sni = params.get('sni') || params.get('peer') || '';
    node.alpn = toList(params.get('alpn'));
    node.fp = params.get('fp') || '';
    node.insecure = isTrue(params.get('insecure')) || isTrue(params.get('allowInsecure'));
    node.pin = toList((params.get('pcs') || '').replace(/~/g, ','))[0] || '';
    node.ech = params.get('ech') || '';
    if (security === 'reality') {
        node.reality = true;
        node.pbk = params.get('pbk') || '';
        node.sid = params.get('sid') || '';
    }
}

function parseVmess(link) {
    let data = null;
    try { data = JSON.parse(decodeBase64(link.slice(8).split('#')[0])); } catch (e) {}
    if (!data) {
        const parts = splitLink(link);
        if (!parts) return null;
        const node = { proto: 'vmess', server: parts.server, port: parseInt(parts.ports), uuid: safeDecode(parts.user), alterId: 0, security: parts.params.get('encryption') || 'auto' };
        applyStreamParams(node, parts.params);
        applyTlsParams(node, parts.params, false);
        return node;
    }
    const net = data.net || 'tcp';
    const params = new URLSearchParams();
    params.set('type', net);
    if (data.type === 'http') params.set('headerType', 'http');
    if (net === 'grpc') {
        params.set('serviceName', data.path || '');
        params.set('mode', data.type || '');
    } else {
        params.set('path', data.path || '');
        if (net === 'xhttp') params.set('mode', data.type && data.type !== 'none' ? data.type : '');
    }
    params.set('host', data.host || '');
    params.set('security', data.tls || 'none');
    ['sni', 'alpn', 'fp', 'insecure', 'allowInsecure', 'pcs', 'ech'].forEach(key => { if (data[key]) params.set(key, data[key]); });
    const node = { proto: 'vmess', server: String(data.add || '').replace(/^\[|\]$/g, ''), port: parseInt(data.port), uuid: data.id, alterId: parseInt(data.aid || 0), security: data.scy || 'auto' };
    applyStreamParams(node, params);
    applyTlsParams(node, params, false);
    return node;
}

function parseVlessOrTrojan(link) {
    const parts = splitLink(link);
    if (!parts) return null;
    const port = parseInt(parts.ports || 443);
    const node = { proto: parts.scheme, server: parts.server, port };
    applyStreamParams(node, parts.params);
    if (parts.scheme === 'vless') {
        node.uuid = safeDecode(parts.user);
        node.flow = parts.params.get('flow') || '';
        node.encryption = parts.params.get('encryption') || '';
        if (node.encryption === 'none') node.encryption = '';
        node.packetEncoding = parts.params.get('packetEncoding') || '';
        applyTlsParams(node, parts.params, [443, 2053, 2083, 2087, 2096, 8443].includes(port));
    } else {
        node.password = safeDecode(parts.user);
        applyTlsParams(node, parts.params, true);
    }
    return node;
}

function parseHysteria2(link) {
    const parts = splitLink(link);
    if (!parts) return null;
    const params = parts.params;
    const ports = [parts.ports, params.get('mport')].filter(Boolean).join(',');
    const hopping = /[,\-]/.test(ports);
    return {
        proto: 'hysteria2',
        server: parts.server,
        port: parseInt(ports || 443),
        ports: hopping ? [...new Set(ports.split(','))].join(',') : '',
        password: safeDecode(parts.user) || params.get('auth') || params.get('password') || '',
        tls: true,
        sni: params.get('sni') || '',
        alpn: toList(params.get('alpn')),
        insecure: isTrue(params.get('insecure')) || isTrue(params.get('allowInsecure')),
        pin: params.get('pinSHA256') || '',
        obfs: params.get('obfs') === 'none' ? '' : params.get('obfs') || '',
        obfsPassword: params.get('obfs-password') || ''
    };
}

function parseShadowsocks(link) {
    let body = link;
    const legacy = link.match(/^ss:\/\/([A-Za-z0-9+\/_=-]+)(#.*)?$/);
    if (legacy) body = 'ss://' + decodeBase64(legacy[1]) + (legacy[2] || '');
    const at = body.lastIndexOf('@');
    if (at === -1) return null;
    const userInfo = body.slice(5, at);
    const parts = splitLink('ss://' + body.slice(at + 1));
    if (!parts) return null;
    let auth = safeDecode(userInfo);
    if (!auth.includes(':')) auth = decodeBase64(auth);
    const colon = auth.indexOf(':');
    if (colon === -1) return null;
    const [plugin, ...options] = (parts.params.get('plugin') || '').split(';');
    return {
        proto: 'ss',
        server: parts.server,
        port: parseInt(parts.ports),
        method: auth.slice(0, colon),
        password: auth.slice(colon + 1),
        plugin: /obfs/.test(plugin) ? 'obfs' : plugin,
        pluginOpts: options.join(';')
    };
}

function parseLink(link) {
    let node = null;
    if (link.startsWith('vmess://')) node = parseVmess(link);
    else if (link.startsWith('vless://') || link.startsWith('trojan://')) node = parseVlessOrTrojan(link);
    else if (link.startsWith('hysteria2://') || link.startsWith('hy2://')) node = parseHysteria2(link);
    else if (link.startsWith('ss://')) node = parseShadowsocks(link);
    if (!node || !node.server || !node.port) return null;
    if ((node.proto === 'vmess' || node.proto === 'vless') && !node.uuid) return null;
    if ((node.proto === 'trojan' || node.proto === 'ss') && !node.password) return null;
    return node;
}
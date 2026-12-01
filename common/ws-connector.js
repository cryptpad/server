// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2024 XWiki CryptPad Team <contact@cryptpad.org> and contributors
const WebSocket = require("ws");
const Http = require("http");

const socketToClient = (ctx, ws) => {
    let handlers = ws.__handlers = {
        messages: [],
        disconnect: []
    };

    ws.on('message', function(msg) {
        handlers.messages.forEach(handler => {
            try {
                handler(msg);
            } catch (e) {
                ctx.Log.error('CLIENT_SOCKET_MESSAGE_ERROR', e);
            }
        });
    });

    ws.on('close', function(code, reason) {
        handlers.disconnect.forEach(handler => {
            try {
                handler(code, reason);
            } catch (e) {
                ctx.Log.error('CLIENT_SOCKET_CLOSE_ERROR', e);
            }
        });
    });

    let isOpen = () => {
        return ws.readyState !== WebSocket.CLOSED;
    };

    return {
        _ws: ws,
        send: (msg) => {
            ws.send(JSON.stringify(msg));
        },
        isOpen,
        disconnect: () => {
            if (isOpen()) {
                ws.close();
            }
        },
        onMessage: (handler) => {
            handlers.messages.push(handler);
        },
        onDisconnect: (handler) => {
            handlers.disconnect.push(handler);
        }
    };
};

module.exports = {
    close: function() {
    },
    initServer: function(ctx, config, onNewClient, cb) {
        if (!cb) { cb = () => { }; };

        const httpServer = Http.createServer();

        const onServerReady = () => {
            let server = new WebSocket.Server({ server: httpServer });
            ctx.self = socketToClient(ctx, server);
            server.on('connection', ws => {
                onNewClient(ctx, socketToClient(ctx, ws));
            });
            ctx.self.onDisconnect(() => {
                httpServer.close(err => { cb(err); });
            });
            cb(void 0, ctx.self);
        };

        const port = config.wsPort || config.port;
        const socket = config.wsSocket || config.socket;
        httpServer.on('error', e => {
            cb(e);
        });
        httpServer.listen(socket ? { path: socket } : { port, host: config.host }, onServerReady);
    },
    initClient: (ctx, config, id, onConnected, cb) => {
        const [type, number] = id.split(':');
        const serv = config?.infra?.[type]?.[+number];

        let wsURL = new URL('ws://localhost');
        if (serv.url) {
            wsURL.href = serv.url;
            wsURL.protocol = wsURL.protocol.replace(/^http/, 'ws');
        } else if (serv.host && serv.port) {
            wsURL.hostname = serv.host;
            wsURL.port = serv.wsPort || serv.port;
        }

        const socket = serv.wsSocket || serv.socket;
        let wsHref = socket ? `ws+unix:${socket}:/` : wsURL.href;
        let ready = false;
        // Try to connect until the remote server is ready
        const again = () => {
            if (ready) { return; }
            let socket = new WebSocket(wsHref);
            socket.on('error', () => {
                ctx.Log.debug('INIT_CLIENT', 'Remote server not ready', id, 'trying again in 1000ms');
                setTimeout(again, 1000); // try again
            }).on('open', () => {
                ready = true;
                let client = socketToClient(ctx, socket);
                onConnected(ctx, client, +number);
                cb();
            });
        };

        again();
    }
};

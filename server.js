const crypto = require("node:crypto");
const http = require("node:http");
const path = require("node:path");
const express = require("express");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const { WebSocketServer } = require("ws");

const USERNAME_PATTERN = /^[a-zA-Z0-9_]{3,24}$/;
const MAX_MESSAGE_LENGTH = 2000;
const HISTORY_LIMIT = 200;
const CHANNELS = new Set(["general", "announcements", "off-topic"]);
const RANK_LEVEL = Object.freeze({ Member: 0, Moderator: 1, Admin: 2, Founder: 3 });
const RANKS = Object.keys(RANK_LEVEL);
function createNexusServer({ dbPath = process.env.NEXUS_DB_PATH || path.join(__dirname, "nexus.db") } = {}) {
    const db = new Database(dbPath);
    db.pragma("journal_mode = WAL");
    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            token TEXT NOT NULL UNIQUE,
            rank TEXT NOT NULL DEFAULT 'Member',
            banned INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            channel TEXT NOT NULL DEFAULT 'general'
        );
    `);

    const userColumns = new Set(db.pragma("table_info(users)").map((column) => column.name));
    if (!userColumns.has("rank")) {
        db.exec("ALTER TABLE users ADD COLUMN rank TEXT NOT NULL DEFAULT 'Member'");
    }
    if (!userColumns.has("banned")) {
        db.exec("ALTER TABLE users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0");
    }
    const messageColumns = new Set(db.pragma("table_info(messages)").map((column) => column.name));
    if (!messageColumns.has("channel")) {
        db.exec("ALTER TABLE messages ADD COLUMN channel TEXT NOT NULL DEFAULT 'general'");
    }
    db.exec(`
        UPDATE users SET rank = 'Founder' WHERE username = 'pqih' COLLATE NOCASE;
        CREATE INDEX IF NOT EXISTS messages_global_created_at
            ON messages(recipient, channel, created_at, id);
        CREATE INDEX IF NOT EXISTS messages_channel_history
            ON messages(channel, recipient, created_at, id);
        CREATE INDEX IF NOT EXISTS messages_direct_conversation
            ON messages(sender, recipient, created_at, id);
    `);

    const app = express();
    app.disable("x-powered-by");
    app.use((req, res, next) => {
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
        res.setHeader("Access-Control-Allow-Headers", "Content-Type");
        res.setHeader("Cache-Control", "no-store");
        if (req.method === "OPTIONS") {
            res.sendStatus(204);
            return;
        }
        next();
    });
    app.get("/health", (_req, res) => res.json({ ok: true }));

    const server = http.createServer(app);
    const chatSockets = new Set();
    const chatWss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });
    const userByToken = db.prepare("SELECT id, username, token, rank, banned FROM users WHERE token = ?");
    const userByName = db.prepare("SELECT id, username, password_hash, token, rank, banned FROM users WHERE username = ?");
    const createUser = db.prepare(
        "INSERT INTO users (username, password_hash, token, rank, banned) VALUES (?, ?, ?, 'Member', 0)"
    );
    const createMessage = db.prepare(
        "INSERT INTO messages (sender, recipient, content, created_at, channel) VALUES (?, ?, ?, ?, ?)"
    );

    function findToken(token) {
        if (typeof token !== "string" || token.length < 32 || token.length > 128) return null;
        return userByToken.get(token) || null;
    }

    function publicUser(row) {
        return {
            id: row.id,
            username: row.username,
            rank: RANK_LEVEL[row.rank] === undefined ? "Member" : row.rank,
            banned: Boolean(row.banned)
        };
    }

    function isFounderAccount(user) {
        return user.username.toLowerCase() === "pqih";
    }

    function canModerateTarget(actor, target) {
        if (!["Founder", "Admin"].includes(actor.rank) ||
            target.username.toLowerCase() === "pqih" ||
            target.id === actor.id) return false;
        return RANK_LEVEL[target.rank] < RANK_LEVEL[actor.rank];
    }

    function send(ws, payload) {
        if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(payload));
    }

    function sendError(ws, message) {
        send(ws, { type: "error", message });
    }

    function notifyMessage(message) {
        for (const ws of chatSockets) {
            const user = ws.nexusUser;
            if (!user) continue;
            if (message.recipient === null ||
                user.username.toLowerCase() === message.sender.toLowerCase() ||
                user.username.toLowerCase() === message.recipient.toLowerCase()) {
                send(ws, { type: "message", message });
            }
        }
    }

    function messageRow(row) {
        return {
            id: row.id,
            sender: row.sender,
            recipient: row.recipient,
            content: row.content,
            created_at: row.created_at,
            channel: row.channel,
            rank: row.rank || "Member"
        };
    }

    function handleAuth(ws, request) {
        const { username, password } = request;
        if (typeof username !== "string" || !USERNAME_PATTERN.test(username)) {
            sendError(ws, "Username must be 3–24 letters, numbers, or underscores.");
            return;
        }
        if (typeof password !== "string" || password.length < 8 || password.length > 128) {
            sendError(ws, "Password must be between 8 and 128 characters.");
            return;
        }

        if (request.type === "signup") {
            const token = crypto.randomBytes(32).toString("base64url");
            try {
                createUser.run(username, bcrypt.hashSync(password, 12), token);
            } catch (error) {
                if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
                    sendError(ws, "That username is already registered.");
                    return;
                }
                throw error;
            }
            if (username.toLowerCase() === "pqih") {
                db.prepare("UPDATE users SET rank = 'Founder' WHERE token = ?").run(token);
            }
            const user = userByToken.get(token);
            ws.nexusUser = publicUser(user);
            send(ws, { type: "authenticated", token, username: user.username, rank: user.rank });
            return;
        }

        const user = userByName.get(username);
        if (!user || !bcrypt.compareSync(password, user.password_hash)) {
            sendError(ws, "Invalid username or password.");
            return;
        }
        if (user.banned) {
            sendError(ws, "This account is banned.");
            return;
        }
        if (isFounderAccount(user) && user.rank !== "Founder") {
            db.prepare("UPDATE users SET rank = 'Founder' WHERE id = ?").run(user.id);
            user.rank = "Founder";
        }
        ws.nexusUser = publicUser(user);
        send(ws, { type: "authenticated", token: user.token, username: user.username, rank: user.rank });
    }

    function listUsers() {
        return db.prepare(
            "SELECT id, username, rank, banned FROM users ORDER BY " +
            "CASE rank WHEN 'Founder' THEN 0 WHEN 'Admin' THEN 1 " +
            "WHEN 'Moderator' THEN 2 ELSE 3 END, username COLLATE NOCASE"
        ).all().map(publicUser);
    }

    function refreshUserLists() {
        const packet = { type: "users", users: listUsers() };
        for (const ws of chatSockets) {
            if (ws.nexusUser) send(ws, packet);
        }
    }

    function closeUserConnections(userId, code, reason) {
        for (const ws of chatSockets) {
            if (ws.nexusUser?.id === userId) ws.close(code, reason);
        }
    }

    function moderate(actor, action, username, rank) {
        if (!actor || !["Founder", "Admin"].includes(actor.rank)) {
            throw new Error("Only Founder or Admin can use moderation actions.");
        }
        if (typeof username !== "string" || !USERNAME_PATTERN.test(username)) {
            throw new Error("Enter a valid username.");
        }
        const target = userByName.get(username);
        if (!target) throw new Error("User not found.");
        const normalizedTarget = publicUser(target);
        if (!canModerateTarget(actor, normalizedTarget)) {
            throw new Error("You can only moderate users with a lower rank.");
        }

        if (action === "set_rank") {
            if (!RANKS.includes(rank) || rank === "Founder") {
                throw new Error("Choose Admin, Moderator, or Member.");
            }
            if (actor.rank === "Admin" && RANK_LEVEL[rank] >= RANK_LEVEL.Admin) {
                throw new Error("Admins can only assign Moderator or Member.");
            }
            db.prepare("UPDATE users SET rank = ? WHERE id = ?").run(rank, target.id);
            for (const ws of chatSockets) {
                if (ws.nexusUser?.id === target.id) ws.nexusUser.rank = rank;
            }
        } else if (action === "ban_user" || action === "unban_user") {
            const banned = action === "ban_user" ? 1 : 0;
            db.prepare("UPDATE users SET banned = ? WHERE id = ?").run(banned, target.id);
            if (banned) closeUserConnections(target.id, 4003, "Account banned");
        } else {
            throw new Error("Unknown moderation action.");
        }

        refreshUserLists();
        return `${target.username} ${action === "set_rank" ? `is now ${rank}.` : bannedText(action)}`;
    }

    function bannedText(action) {
        return action === "ban_user" ? "was banned." : "was unbanned.";
    }

    function handleModeration(ws, request) {
        try {
            const username = request.username ?? request.target;
            const message = moderate(ws.nexusUser, request.type, username, request.rank);
            send(ws, { type: "command_result", ok: true, message });
        } catch (error) {
            sendError(ws, error.message);
        }
    }

    function handleCommand(ws, content) {
        if (!content.startsWith("/")) return false;
        const match = content.match(/^\/(rank|ban|unban)\s+([a-zA-Z0-9_]{3,24})(?:\s+(Admin|Moderator|Member))?\s*$/i);
        if (!match) {
            sendError(ws, "Use /rank <username> <Admin|Moderator|Member>, /ban <username>, or /unban <username>.");
            return true;
        }
        const action = match[1].toLowerCase() === "rank" ? "set_rank" :
            match[1].toLowerCase() === "ban" ? "ban_user" : "unban_user";
        try {
            const rank = match[3] && RANKS.find((item) => item.toLowerCase() === match[3].toLowerCase());
            const result = moderate(ws.nexusUser, action, match[2], rank);
            send(ws, { type: "command_result", ok: true, message: result });
        } catch (error) {
            sendError(ws, error.message);
        }
        return true;
    }

    function handleChatRequest(ws, request) {
        if (!request || typeof request !== "object" || Array.isArray(request)) {
            sendError(ws, "Invalid request.");
            return;
        }
        if (request.type === "signup" || request.type === "login") {
            if (ws.nexusUser) {
                sendError(ws, "This connection is already authenticated.");
                return;
            }
            handleAuth(ws, request);
            return;
        }

        const user = ws.nexusUser;
        if (!user) {
            sendError(ws, "Authenticate before using chat.");
            return;
        }

        if (["set_rank", "ban_user", "unban_user"].includes(request.type)) {
            handleModeration(ws, request);
            return;
        }

        if (request.type === "users") {
            send(ws, { type: "users", users: listUsers() });
            return;
        }

        if (request.type === "history") {
            const recipient = request.recipient === null || request.recipient === undefined || request.recipient === ""
                ? null
                : request.recipient;
            if (recipient !== null && typeof recipient !== "string") {
                sendError(ws, "Invalid recipient.");
                return;
            }
            let rows;
            if (recipient === null) {
                const channel = request.channel || "general";
                if (!CHANNELS.has(channel)) {
                    sendError(ws, "Unknown channel.");
                    return;
                }
                rows = db.prepare(
                    "SELECT m.id, m.sender, m.recipient, m.content, m.created_at, m.channel, u.rank " +
                    "FROM messages m LEFT JOIN users u ON u.username = m.sender " +
                    "WHERE m.recipient IS NULL AND m.channel = ? ORDER BY m.id DESC LIMIT ?"
                ).all(channel, HISTORY_LIMIT).reverse();
                send(ws, {
                    type: "history",
                    recipient: null,
                    channel,
                    messages: rows.map(messageRow)
                });
                return;
            } else {
                const target = userByName.get(recipient);
                if (!target || target.banned) {
                    sendError(ws, "User not found.");
                    return;
                }
                rows = db.prepare(
                    "SELECT m.id, m.sender, m.recipient, m.content, m.created_at, m.channel, u.rank " +
                    "FROM messages m LEFT JOIN users u ON u.username = m.sender " +
                    "WHERE (m.sender = ? AND m.recipient = ?) OR (m.sender = ? AND m.recipient = ?) " +
                    "ORDER BY m.id DESC LIMIT ?"
                ).all(user.username, target.username, target.username, user.username, HISTORY_LIMIT).reverse();
            }
            send(ws, {
                type: "history",
                recipient,
                channel: "dm",
                messages: rows.map(messageRow)
            });
            return;
        }

        if (request.type === "send_message") {
            const content = typeof request.content === "string" ? request.content.trim() : "";
            if (!content || content.length > MAX_MESSAGE_LENGTH) {
                sendError(ws, `Messages must be between 1 and ${MAX_MESSAGE_LENGTH} characters.`);
                return;
            }
            if (handleCommand(ws, content)) return;

            let recipient = null;
            if (request.recipient !== null && request.recipient !== undefined && request.recipient !== "") {
                if (typeof request.recipient !== "string") {
                    sendError(ws, "Invalid recipient.");
                    return;
                }
                const target = userByName.get(request.recipient);
                if (!target || target.banned) {
                    sendError(ws, "User not found.");
                    return;
                }
                recipient = target.username;
            }

            let channel = "dm";
            if (recipient === null) {
                channel = request.channel || "general";
                if (!CHANNELS.has(channel)) {
                    sendError(ws, "Unknown channel.");
                    return;
                }
                if (channel === "announcements" && !["Founder", "Admin"].includes(user.rank)) {
                    sendError(ws, "Only Founder and Admin can post in #announcements.");
                    return;
                }
            }

            const createdAt = new Date().toISOString();
            const result = createMessage.run(user.username, recipient, content, createdAt, channel);
            const message = {
                id: Number(result.lastInsertRowid),
                sender: user.username,
                recipient,
                content,
                created_at: createdAt,
                channel,
                rank: user.rank
            };
            notifyMessage(message);
            send(ws, { type: "message_sent", message });
            return;
        }

        sendError(ws, "Unknown request type.");
    }

    chatWss.on("connection", (ws, req) => {
        const url = new URL(req.url, "http://localhost");
        const token = url.searchParams.get("token");
        if (token) {
            const user = findToken(token);
            if (!user) {
                send(ws, { type: "error", message: "Invalid session token." });
                ws.close(4001, "Invalid session");
                return;
            }
            if (user.banned) {
                send(ws, { type: "error", message: "This account is banned." });
                ws.close(4003, "Account banned");
                return;
            }
            ws.nexusUser = publicUser(user);
            send(ws, { type: "ready", username: user.username, rank: user.rank });
        }

        chatSockets.add(ws);
        ws.on("message", (data) => {
            try {
                const request = JSON.parse(data.toString());
                handleChatRequest(ws, request);
            } catch (error) {
                console.error("Chat request failed:", error);
                sendError(ws, "Unable to process request.");
            }
        });
        ws.on("close", () => chatSockets.delete(ws));
        ws.on("error", (error) => console.error("Chat WebSocket error:", error.message));
    });

    server.on("upgrade", (req, socket, head) => {
        let url;
        try {
            url = new URL(req.url, "http://localhost");
        } catch {
            socket.destroy();
            return;
        }

        if (url.pathname === "/chat") {
            chatWss.handleUpgrade(req, socket, head, (ws) => chatWss.emit("connection", ws, req));
            return;
        }

        socket.write(
            "HTTP/1.1 404 Not Found\r\n" +
            "Connection: close\r\n" +
            "Content-Length: 0\r\n\r\n"
        );
        socket.destroy();
    });

    return {
        app,
        server,
        db,
        close() {
            for (const ws of chatSockets) ws.close(1001, "Server shutting down");
            chatWss.close();
            db.close();
            if (server.listening) server.close();
        }
    };
}

if (require.main === module) {
    const port = Number(process.env.PORT || 3000);
    const host = process.env.HOST || "0.0.0.0";
    const nexus = createNexusServer();
    nexus.server.listen(port, host, () => {
        console.log(`NEXUS chat relay listening on ${host}:${port}`);
    });
    nexus.server.on("error", (error) => {
        console.error("Failed to start NEXUS Wisp relay:", error);
        process.exitCode = 1;
    });
}

module.exports = { createNexusServer };

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const express = require("express");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const { WebSocketServer } = require("ws");

const USERNAME_PATTERN = /^[a-zA-Z0-9_]{3,24}$/;
const MAX_MESSAGE_LENGTH = 2000;
const HISTORY_LIMIT = 200;
const HEARTBEAT_INTERVAL_MS = 25_000;
const CHANNELS = new Set(["general", "announcements", "off-topic"]);
const RANK_LEVEL = Object.freeze({ Member: 0, Moderator: 1, Admin: 2, Founder: 3 });
const RANKS = Object.keys(RANK_LEVEL);
function createNexusServer({
    dbPath = process.env.DB_PATH || process.env.NEXUS_DB_PATH || "nexus.db",
    heartbeatIntervalMs = HEARTBEAT_INTERVAL_MS
} = {}) {
    const nexusHtmlPath = path.join(__dirname, "Nexus.html");
    const buildHash = crypto.createHash("sha256").update(fs.readFileSync(nexusHtmlPath)).digest("hex");
    const updatedAt = fs.statSync(nexusHtmlPath).mtime.toISOString();
    const db = new Database(dbPath);
    db.pragma("journal_mode = WAL");
    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            token TEXT NOT NULL UNIQUE,
            rank TEXT NOT NULL DEFAULT 'Member',
            banned INTEGER NOT NULL DEFAULT 0,
            display_name TEXT NOT NULL DEFAULT '',
            bio TEXT NOT NULL DEFAULT '',
            avatar_color TEXT NOT NULL DEFAULT '#5865f2',
            status_text TEXT NOT NULL DEFAULT ''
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
    if (!userColumns.has("display_name")) {
        db.exec("ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''");
    }
    if (!userColumns.has("bio")) {
        db.exec("ALTER TABLE users ADD COLUMN bio TEXT NOT NULL DEFAULT ''");
    }
    if (!userColumns.has("avatar_color")) {
        db.exec("ALTER TABLE users ADD COLUMN avatar_color TEXT NOT NULL DEFAULT '#5865f2'");
    }
    if (!userColumns.has("status_text")) {
        db.exec("ALTER TABLE users ADD COLUMN status_text TEXT NOT NULL DEFAULT ''");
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
    const sendNexusHtml = (_req, res) => res.sendFile(nexusHtmlPath);
    app.get("/", sendNexusHtml);
    app.get("/Nexus.html", sendNexusHtml);
    app.get("/version", (_req, res) => res.json({ hash: buildHash, updatedAt }));
    app.get("/health", (_req, res) => res.json({ ok: true }));

    const server = http.createServer(app);
    const chatSockets = new Set();
    const activeUsers = new Map();
    const chatWss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });
    const userByToken = db.prepare(
        "SELECT id, username, token, rank, banned, display_name, bio, avatar_color, status_text FROM users WHERE token = ?"
    );
    const userById = db.prepare(
        "SELECT id, username, token, rank, banned, display_name, bio, avatar_color, status_text FROM users WHERE id = ?"
    );
    const userByName = db.prepare(
        "SELECT id, username, password_hash, token, rank, banned, display_name, bio, avatar_color, status_text " +
        "FROM users WHERE username = ?"
    );
    const createUser = db.prepare(
        "INSERT INTO users (username, password_hash, token, rank, banned) VALUES (?, ?, ?, 'Member', 0)"
    );
    const updateProfile = db.prepare(
        "UPDATE users SET display_name = ?, bio = ?, avatar_color = ?, status_text = ? WHERE id = ?"
    );
    const createMessage = db.prepare(
        "INSERT INTO messages (sender, recipient, content, created_at, channel) VALUES (?, ?, ?, ?, ?)"
    );
    const heartbeatTimer = setInterval(() => {
        for (const ws of chatSockets) {
            if (ws.readyState !== ws.OPEN) continue;
            if (!ws.isAlive) {
                ws.terminate();
                continue;
            }
            ws.isAlive = false;
            ws.ping();
        }
    }, heartbeatIntervalMs);
    heartbeatTimer.unref();

    function findToken(token) {
        if (typeof token !== "string" || token.length < 32 || token.length > 128) return null;
        return userByToken.get(token) || null;
    }

    function publicUser(row) {
        const avatarColor = /^#[0-9a-fA-F]{6}$/.test(row.avatar_color || "")
            ? row.avatar_color.toLowerCase()
            : "#5865f2";
        return {
            id: row.id,
            username: row.username,
            rank: RANK_LEVEL[row.rank] === undefined ? "Member" : row.rank,
            banned: Boolean(row.banned),
            display_name: row.display_name || "",
            bio: row.bio || "",
            avatar_color: avatarColor,
            status_text: row.status_text || "",
            online: Boolean(activeUsers.get(row.id)?.size)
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
            rank: row.rank || "Member",
            display_name: row.display_name || "",
            bio: row.bio || "",
            avatar_color: row.avatar_color || "#5865f2",
            status_text: row.status_text || ""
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
            refreshUserLists();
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
        db.prepare("UPDATE users SET rank = 'Founder' WHERE username = 'pqih' COLLATE NOCASE").run();
        return db.prepare(
            "SELECT id, username, rank, banned, display_name, bio, avatar_color, status_text FROM users ORDER BY " +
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

    function addActiveUser(ws, user) {
        const connections = activeUsers.get(user.id) || new Set();
        connections.add(ws);
        activeUsers.set(user.id, connections);
        ws.presenceUserId = user.id;
    }

    function removeActiveUser(ws) {
        if (ws.presenceUserId === undefined) return;
        const userId = ws.presenceUserId;
        const connections = activeUsers.get(userId);
        connections?.delete(ws);
        if (!connections?.size) activeUsers.delete(userId);
        ws.presenceUserId = undefined;
        refreshUserLists();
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

        const authenticatedUser = ws.nexusUser;
        if (!authenticatedUser) {
            sendError(ws, "Authenticate before using chat.");
            return;
        }
        const account = userById.get(authenticatedUser.id);
        if (!account || account.banned) {
            ws.close(account ? 4003 : 4001, account ? "Account banned" : "Invalid session");
            return;
        }
        if (isFounderAccount(account) && account.rank !== "Founder") {
            db.prepare("UPDATE users SET rank = 'Founder' WHERE id = ?").run(account.id);
            account.rank = "Founder";
        }
        const user = ws.nexusUser = publicUser(account);

        if (["set_rank", "ban_user", "unban_user"].includes(request.type)) {
            handleModeration(ws, request);
            return;
        }

        if (request.type === "users") {
            send(ws, { type: "users", users: listUsers() });
            return;
        }

        if (request.type === "update_profile") {
            const fields = [
                ["display_name", 32],
                ["bio", 160],
                ["avatar_color", 7],
                ["status_text", 64]
            ];
            const profile = {};
            for (const [field, maxLength] of fields) {
                if (typeof request[field] !== "string" || request[field].length > maxLength) {
                    sendError(ws, `Invalid ${field.replace("_", " ")}.`);
                    return;
                }
                profile[field] = request[field].trim();
            }
            if (!/^#[0-9a-fA-F]{6}$/.test(profile.avatar_color)) {
                sendError(ws, "Avatar color must be a six-digit hex color.");
                return;
            }
            updateProfile.run(
                profile.display_name,
                profile.bio,
                profile.avatar_color.toLowerCase(),
                profile.status_text,
                user.id
            );
            for (const activeSocket of chatSockets) {
                if (activeSocket.nexusUser?.id === user.id) {
                    activeSocket.nexusUser = publicUser(userById.get(user.id));
                }
            }
            refreshUserLists();
            send(ws, { type: "profile_updated", user: publicUser(userById.get(user.id)) });
            return;
        }

        if (request.type === "history") {
            const requestId = Number.isSafeInteger(request.request_id) && request.request_id >= 0
                ? request.request_id
                : null;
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
                    "SELECT m.id, m.sender, m.recipient, m.content, m.created_at, m.channel, u.rank, " +
                    "u.display_name, u.bio, u.avatar_color, u.status_text " +
                    "FROM messages m LEFT JOIN users u ON u.username = m.sender " +
                    "WHERE m.recipient IS NULL AND m.channel = ? ORDER BY m.id DESC LIMIT ?"
                ).all(channel, HISTORY_LIMIT).reverse();
                send(ws, {
                    type: "history",
                    recipient: null,
                    channel,
                    request_id: requestId,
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
                    "SELECT m.id, m.sender, m.recipient, m.content, m.created_at, m.channel, u.rank, " +
                    "u.display_name, u.bio, u.avatar_color, u.status_text " +
                    "FROM messages m LEFT JOIN users u ON u.username = m.sender " +
                    "WHERE (m.sender = ? AND m.recipient = ?) OR (m.sender = ? AND m.recipient = ?) " +
                    "ORDER BY m.id DESC LIMIT ?"
                ).all(user.username, target.username, target.username, user.username, HISTORY_LIMIT).reverse();
            }
            send(ws, {
                type: "history",
                recipient,
                channel: "dm",
                request_id: requestId,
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
                rank: user.rank,
                display_name: user.display_name,
                bio: user.bio,
                avatar_color: user.avatar_color,
                status_text: user.status_text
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
            if (isFounderAccount(user) && user.rank !== "Founder") {
                db.prepare("UPDATE users SET rank = 'Founder' WHERE id = ?").run(user.id);
                user.rank = "Founder";
            }
            ws.nexusUser = publicUser(user);
        }

        chatSockets.add(ws);
        ws.isAlive = true;
        ws.on("pong", () => {
            ws.isAlive = true;
        });
        ws.on("message", (data) => {
            try {
                const request = JSON.parse(data.toString());
                handleChatRequest(ws, request);
            } catch (error) {
                console.error("Chat request failed:", error);
                sendError(ws, "Unable to process request.");
            }
        });
        ws.on("close", () => {
            chatSockets.delete(ws);
            removeActiveUser(ws);
        });
        ws.on("error", (error) => console.error("Chat WebSocket error:", error.message));
        if (ws.nexusUser && token) {
            send(ws, {
                type: "ready",
                username: ws.nexusUser.username,
                rank: ws.nexusUser.rank,
                user: ws.nexusUser
            });
            addActiveUser(ws, ws.nexusUser);
            refreshUserLists();
        }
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

    let closePromise = null;
    return {
        app,
        server,
        db,
        close() {
            if (closePromise) return closePromise;
            clearInterval(heartbeatTimer);
            const sockets = [...chatSockets];
            for (const ws of sockets) {
                ws.removeAllListeners("message");
                ws.close(1001, "Server shutting down");
            }
            chatWss.close();
            const serverClosed = server.listening
                ? new Promise((resolve, reject) => {
                    server.close((error) => error ? reject(error) : resolve());
                })
                : Promise.resolve();
            const forceCloseTimer = setTimeout(() => {
                for (const ws of sockets) {
                    if (ws.readyState !== ws.CLOSED) ws.terminate();
                }
            }, 5000);
            forceCloseTimer.unref();
            closePromise = serverClosed.finally(() => {
                clearTimeout(forceCloseTimer);
                db.close();
            });
            return closePromise;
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
        nexus.close().catch((closeError) => {
            console.error("Failed to close NEXUS chat relay:", closeError);
        });
    });
    const shutdown = () => {
        nexus.close().catch((error) => {
            console.error("Failed to close NEXUS chat relay:", error);
            process.exitCode = 1;
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
}

module.exports = { createNexusServer };

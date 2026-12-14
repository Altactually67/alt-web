import http from "node:http";
import path from "node:path";
import { readdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import express from "express";
import { UserStore, UserStoreError } from "./user-store.mjs";
import { server as wisp, logging } from "@mercuryworkshop/wisp-js/server";
import { scramjetPath } from "@mercuryworkshop/scramjet/path";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const hostedMoviesPath = path.join(root, "public", "movies");
const loginPagePath = path.join(root, "public", "login.html");
const devPagePath = path.join(root, "public", "dev.html");
const sessionCookieName = "altweb_session";
const sessionCookieMaxAge = 7 * 24 * 60 * 60;
const movieExtensions = new Set([".avi", ".m4v", ".mkv", ".mov", ".mp4", ".mpeg", ".mpg", ".ts", ".webm"]);
const require = createRequire(import.meta.url);
const libcurlPath = path.resolve(
	path.dirname(require.resolve("@mercuryworkshop/libcurl-transport")),
	"../dist"
);
const app = express();
const userStore = new UserStore(process.env.AUTH_STORE_PATH || path.join(root, "data", "users.json"));
const loginAttempts = new Map();

await userStore.initialize(process.env.BOOTSTRAP_OWNER_USERNAME, process.env.BOOTSTRAP_OWNER_PASSWORD);
if (!userStore.configured) {
	if (process.env.NODE_ENV === "production") {
		throw new Error("Set BOOTSTRAP_OWNER_USERNAME and BOOTSTRAP_OWNER_PASSWORD before first startup in production.");
	}
	const credentials = await userStore.initializeDevelopmentAccounts();
	console.warn("Development accounts were created. Do not use these accounts in production.");
	for (const account of credentials) {
		console.log(`${account.username} test account password: ${account.password}`);
	}
}

async function listHostedMovies(directory = hostedMoviesPath, relativeDirectory = "") {
	const entries = await readdir(directory, { withFileTypes: true });
	const movies = [];
	for (const entry of entries) {
		if (entry.name.startsWith(".")) continue;
		const relativePath = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
		if (entry.isDirectory()) {
			movies.push(...await listHostedMovies(path.join(directory, entry.name), relativePath));
		} else if (entry.isFile() && movieExtensions.has(path.extname(entry.name).toLowerCase())) {
			movies.push({
				path: relativePath,
				name: entry.name,
				url: `/movies/${relativePath.split("/").map(encodeURIComponent).join("/")}`
			});
		}
	}
	return movies;
}

function getSessionToken(req) {
	const cookie = req.headers.cookie?.split(";").map(value => value.trim())
		.find(value => value.startsWith(`${sessionCookieName}=`));
	return cookie?.slice(sessionCookieName.length + 1);
}

function setSessionCookie(req, res, token) {
	const secure = req.secure || process.env.COOKIE_SECURE === "true";
	res.setHeader("Set-Cookie", `${sessionCookieName}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${sessionCookieMaxAge}${secure ? "; Secure" : ""}`);
}

function clearSessionCookie(req, res) {
	const secure = req.secure || process.env.COOKIE_SECURE === "true";
	res.setHeader("Set-Cookie", `${sessionCookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secure ? "; Secure" : ""}`);
}

function requireRole(...roles) {
	return (req, res, next) => {
		if (!roles.includes(req.authUser.role)) return res.status(403).json({ error: "You do not have permission to do that." });
		next();
	};
}

function validJsonRequest(req, res, next) {
	if (!req.is("application/json")) return res.status(415).json({ error: "Send this request as JSON." });
	next();
}

function isAdmin(role) {
	return role === "owner" || role === "admin";
}

function sendAccessDeniedPage(res) {
	return res.status(403).type("html").send(`<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>403 · Access denied</title>
	<style>
		:root { color-scheme: dark; font-family: Inter, ui-sans-serif, system-ui, sans-serif; }
		body { min-height: 100vh; display: grid; place-items: center; margin: 0; padding: 24px; color: #e5e7eb; background: #080d12; }
		main { width: min(460px, 100%); border: 1px solid rgba(248,113,113,.25); border-radius: 20px; padding: 32px; background: #10171e; box-shadow: 0 24px 80px #0007; }
		.code { color: #f87171; font-size: 11px; font-weight: 750; letter-spacing: .2em; }
		h1 { margin: 20px 0 8px; font-size: 26px; }
		p { color: #a7b0b7; font-size: 14px; line-height: 1.6; }
		a { display: inline-block; margin-top: 12px; color: #5eead4; font-size: 13px; }
	</style>
</head>
<body>
	<main role="alert">
		<div class="code">ERROR 403</div>
		<h1>Access denied</h1>
		<p>Your account does not have permission to open this area.</p>
		<a href="/">Return to Alt-Web</a>
	</main>
</body>
</html>`);
}

function validateUserChanges(req, res, next) {
	const changes = req.body;
	if (!changes || typeof changes !== "object" || Array.isArray(changes)) {
		return res.status(400).json({ error: "Provide user changes as a JSON object." });
	}
	const keys = Object.keys(changes);
	if (!keys.length || keys.some(key => !["role", "status"].includes(key))) {
		return res.status(400).json({ error: "Only role and status can be changed." });
	}
	if (keys.includes("role") && typeof changes.role !== "string") {
		return res.status(400).json({ error: "Role must be a string." });
	}
	if (keys.includes("status") && typeof changes.status !== "string") {
		return res.status(400).json({ error: "Status must be a string." });
	}
	req.userChanges = changes;
	next();
}

function authenticateRequest(req, res, next) {
	res.setHeader("Cache-Control", "no-store");
	userStore.getSessionUser(getSessionToken(req)).then(user => {
		if (!user) {
			if (req.path.startsWith("/api/") || req.path.startsWith("/movies/")) {
				return res.status(401).json({ error: "Sign in to access this resource." });
			}
			return res.redirect("/login.html");
		}
		req.authUser = user;
		let requestPath;
		try {
			requestPath = path.posix.normalize(decodeURIComponent(req.path));
		} catch (error) {
			if (error instanceof URIError) return res.status(400).send("Invalid request path.");
			return next(error);
		}
		if (requestPath === "/dev.html" && !isAdmin(user.role)) {
			return sendAccessDeniedPage(res);
		}
		if (user.role === "guest" && (requestPath === "/movies" || requestPath.startsWith("/movies/"))) {
			return res.status(403).json({ error: "Guest accounts cannot play hosted movies." });
		}
		next();
	}).catch(next);
}

logging.set_level(logging.NONE);
wisp.options.dns_result_order = "ipv4first";

app.use((req, res, next) => {
	res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
	next();
});

app.use(express.json({ limit: "16kb" }));
app.get("/login.html", (_req, res) => {
	res.setHeader("Cache-Control", "no-store");
	res.sendFile(loginPagePath);
});
app.post("/api/auth/login", validJsonRequest, async (req, res, next) => {
	try {
		if (!userStore.configured) return res.status(503).json({ error: "The owner account has not been initialized. Set the bootstrap environment variables and restart the server." });
		const address = req.socket.remoteAddress || "unknown";
		const now = Date.now();
		const attempts = loginAttempts.get(address);
		if (attempts && attempts.expiresAt <= now) loginAttempts.delete(address);
		const current = loginAttempts.get(address);
		if (current && current.count >= 10) return res.status(429).json({ error: "Too many sign-in attempts. Try again later." });
		const user = await userStore.authenticate(req.body?.username, req.body?.password);
		if (!user) {
			const nextAttempts = current || { count: 0, expiresAt: now + 15 * 60 * 1000 };
			nextAttempts.count++;
			loginAttempts.set(address, nextAttempts);
			return res.status(401).json({ error: "Username or password is incorrect, or this account is suspended." });
		}
		loginAttempts.delete(address);
		const token = await userStore.createSession(user.id);
		setSessionCookie(req, res, token);
		res.json({ user });
	} catch (error) {
		next(error);
	}
});
const accountSuggestionAttempts = new Map();
app.post("/api/account-suggestions", validJsonRequest, async (req, res, next) => {
	try {
		const address = req.socket.remoteAddress || "unknown";
		const now = Date.now();
		const attempts = accountSuggestionAttempts.get(address);
		if (attempts && attempts.expiresAt <= now) accountSuggestionAttempts.delete(address);
		const current = accountSuggestionAttempts.get(address);
		if (current && current.count >= 5) {
			return res.status(429).json({ error: "Too many account requests. Try again later." });
		}
		const suggestion = await userStore.suggestAccount(req.body?.username, req.body?.message);
		const nextAttempts = current || { count: 0, expiresAt: now + 60 * 60 * 1000 };
		nextAttempts.count++;
		accountSuggestionAttempts.set(address, nextAttempts);
		res.status(201).json({ suggestion: { id: suggestion.id, username: suggestion.username, createdAt: suggestion.createdAt } });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.get("/api/auth/me", async (req, res, next) => {
	try {
		res.setHeader("Cache-Control", "no-store");
		const user = await userStore.getSessionUser(getSessionToken(req));
		res.json({ user, setupRequired: !userStore.configured });
	} catch (error) {
		next(error);
	}
});

app.use(authenticateRequest);
app.post("/api/auth/logout", validJsonRequest, async (req, res, next) => {
	try {
		await userStore.revokeSession(getSessionToken(req));
		clearSessionCookie(req, res);
		res.json({ ok: true });
	} catch (error) {
		next(error);
	}
});
app.patch("/api/profile", validJsonRequest, async (req, res, next) => {
	try {
		const user = await userStore.updateProfile(req.authUser.id, req.body);
		res.json({ user });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.get("/api/admin/users", requireRole("owner", "admin"), (_req, res) => {
	res.json({ users: userStore.listUsers() });
});
app.get("/api/admin/account-suggestions", requireRole("owner", "admin"), (_req, res) => {
	res.json({ suggestions: userStore.listAccountSuggestions() });
});
app.post("/api/admin/users", requireRole("owner", "admin"), validJsonRequest, async (req, res, next) => {
	try {
		const { username, password, role } = req.body || {};
		const user = await userStore.createUser(username, password, role, req.authUser);
		res.status(201).json({ user });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.patch("/api/admin/users/:id", validJsonRequest, validateUserChanges, async (req, res, next) => {
	try {
		const changes = req.userChanges;
		const role = req.authUser.role;
		const target = userStore.listUsers().find(user => user.id === req.params.id);
		if (!target) return res.status(404).json({ error: "Account not found." });
		if (target.id === req.authUser.id) return res.status(403).json({ error: "You cannot change your own account here." });
		if (!isAdmin(role)) {
			return res.status(403).json({ error: "You do not have permission to manage accounts." });
		} else if (role !== "owner" && (target.role === "owner" || changes.role === "owner")) {
			return res.status(403).json({ error: "Only an owner can manage owner accounts." });
		}
		const user = await userStore.updateUser(target.id, changes, req.authUser);
		res.json({ user });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.get("/api/admin/audit", requireRole("owner", "admin"), (_req, res) => {
	res.json({ events: userStore.listAudit() });
});
app.get("/api/notifications", (req, res) => {
	res.setHeader("Cache-Control", "no-store");
	const limit = req.query.limit === undefined ? 500 : Number(req.query.limit);
	if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
		return res.status(400).json({ error: "Notification limit must be between 1 and 500." });
	}
	res.json({
		notifications: userStore.listNotifications(req.authUser.id, limit),
		unreadCount: userStore.countUnreadNotifications(req.authUser.id)
	});
});
app.patch("/api/notifications/:id", validJsonRequest, async (req, res, next) => {
	try {
		if (!req.body || typeof req.body !== "object" || Array.isArray(req.body) ||
			Object.keys(req.body).length !== 1 || req.body.read !== true) {
			return res.status(400).json({ error: "Set read to true to dismiss a notification." });
		}
		const notification = await userStore.markNotificationRead(req.authUser.id, req.params.id);
		res.json({ notification });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.post("/api/notifications/read-all", validJsonRequest, async (req, res, next) => {
	try {
		await userStore.markAllNotificationsRead(req.authUser.id);
		res.json({ unreadCount: userStore.countUnreadNotifications(req.authUser.id) });
	} catch (error) {
		next(error);
	}
});
app.get("/api/chat/channels", (req, res) => {
	res.setHeader("Cache-Control", "no-store");
	res.json({ channels: userStore.listChatChannels(req.authUser) });
});
app.get("/api/chat/messages", (req, res, next) => {
	res.setHeader("Cache-Control", "no-store");
	try {
		res.json({ messages: userStore.listChatMessages(req.query.channel, req.authUser), user: req.authUser });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.post("/api/chat/messages", validJsonRequest, async (req, res, next) => {
	try {
		const message = await userStore.addChatMessage(req.authUser, req.body?.text, req.body?.channelId);
		res.status(201).json({ message });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.get("/api/dms", (req, res) => {
	res.setHeader("Cache-Control", "no-store");
	res.json({ conversations: userStore.listDirectConversations(req.authUser.id) });
});
app.get("/api/dms/:userId/messages", async (req, res, next) => {
	try {
		res.setHeader("Cache-Control", "no-store");
		await userStore.markDirectMessagesRead(req.authUser.id, req.params.userId);
		res.json({
			user: userStore.listUsers().find(user => user.id === req.params.userId),
			messages: userStore.listDirectMessages(req.authUser.id, req.params.userId)
		});
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.post("/api/dms/:userId/messages", validJsonRequest, async (req, res, next) => {
	try {
		const message = await userStore.addDirectMessage(req.authUser, req.params.userId, req.body?.text);
		res.status(201).json({ message });
	} catch (error) {
		if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
		next(error);
	}
});
app.get("/api/movies", async (_req, res) => {
	res.setHeader("Cache-Control", "no-store");
	res.json(await listHostedMovies());
});
app.use((req, res, next) => {
	if (req.path === "/api" || req.path.startsWith("/api/")) {
		return res.status(404).json({ error: "API endpoint not found." });
	}
	next();
});

app.use("/scram", express.static(scramjetPath));
app.use("/baremux", express.static(baremuxPath));
app.use("/libcurl", express.static(libcurlPath));
app.use("/proxy", express.static(path.join(root, "public", "proxy")));
app.use("/messages", express.static(path.join(root, "public", "messages")));
app.use("/games", express.static(path.join(root, "public", "games")));
app.get("/dev.html", (_req, res) => res.sendFile(devPagePath));
app.use("/movies", express.static(hostedMoviesPath));
app.use("/v86", express.static(path.join(root, "public", "v86")));
app.use(express.static(path.join(root, "public")));
app.get("/", (req, res) => res.sendFile(path.join(root, "public", "index.html")));
app.get("/index.html", (req, res) => res.sendFile(path.join(root, "public", "index.html")));
app.get("/games.html", (req, res) => res.sendFile(path.join(root, "public", "games.html")));
app.get("/offline.html", (req, res) => res.sendFile(path.join(root, "public", "offline.html")));
app.get("/offline-sw.js", (req, res) => res.sendFile(path.join(root, "public", "offline-sw.js")));

const server = http.createServer(app);

server.on("upgrade", (req, socket, head) => {
	if (req.url?.startsWith("/wisp/")) {
		userStore.getSessionUser(getSessionToken(req)).then(user => {
			if (!user || user.role === "guest") {
				socket.write(`HTTP/1.1 ${user ? "403 Forbidden" : "401 Unauthorized"}\r\nConnection: close\r\n\r\n`);
				socket.destroy();
				return;
			}
			wisp.routeRequest(req, socket, head);
		}).catch(error => {
			console.error("Could not validate proxy session.", error);
			socket.destroy();
		});
	} else {
		socket.end();
	}
});

app.use((error, _req, res, _next) => {
	if (error instanceof UserStoreError) return res.status(error.status).json({ error: error.message });
	if (error.status === 400 && error.type === "entity.parse.failed") {
		return res.status(400).json({ error: "Request body must contain valid JSON." });
	}
	if (error.status === 413 && error.type === "entity.too.large") {
		return res.status(413).json({ error: "Request body is too large." });
	}
	console.error("Request failed.", error);
	res.status(500).json({ error: "The request could not be completed." });
});

const port = Number.parseInt(process.env.PORT || "8080", 10);
server.listen(port, "0.0.0.0", () => {
	console.log(`Alt-Web listening at http://localhost:${port}`);
});

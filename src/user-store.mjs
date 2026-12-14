import { createHash, randomBytes, randomUUID, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const SESSION_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
const PASSWORD_BYTES = 64;
const PASSWORD_SCRYPT_OPTIONS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const USERNAME_PATTERN = /^[a-zA-Z0-9._-]{3,32}$/;
const ROLES = new Set(["owner", "admin", "moderator", "member", "guest"]);
const CHAT_CHANNELS = [
	{ id: "welcome", name: "welcome", category: "Start here", description: "New accounts are announced here.", readOnly: true },
	{ id: "community", name: "community", category: "General", description: "Messages shared with everyone signed in." },
	{ id: "gaming", name: "gaming", category: "Topics", description: "Games, recommendations, and play." },
	{ id: "school", name: "school", category: "Topics", description: "Study help and school discussions." },
	{ id: "sports", name: "sports", category: "Topics", description: "Teams, games, and all things sports." },
	{ id: "mod", name: "mod", category: "Staff", description: "Private moderator discussion.", staffOnly: true },
	{ id: "bot", name: "bot", category: "Tools", description: "A home for future bot commands." }
];
const CHAT_CHANNELS_BY_ID = new Map(CHAT_CHANNELS.map(channel => [channel.id, channel]));
const STAFF_ROLES = new Set(["owner", "admin", "moderator"]);
const PROFILE_FONTS = new Set(["system", "serif", "mono", "rounded"]);
const PROFILE_NAME_CARDS = new Set(["glass", "neon", "aurora", "minimal"]);
const PROFILE_FIELDS = new Set(["displayName", "bio", "avatarUrl", "bannerUrl", "font", "nameCard", "accentColor", "secondaryColor"]);
const DEFAULT_PROFILE = {
	displayName: "",
	bio: "",
	avatarUrl: "",
	bannerUrl: "",
	font: "system",
	nameCard: "glass",
	accentColor: "#5eead4",
	secondaryColor: "#8b5cf6"
};

export class UserStoreError extends Error {
	constructor(message, status = 400) {
		super(message);
		this.name = "UserStoreError";
		this.status = status;
	}
}

function hashToken(token) {
	return createHash("sha256").update(token).digest("hex");
}

function publicUser(user) {
	const { passwordHash, passwordSalt, ...safeUser } = user;
	return { ...safeUser, profile: { ...DEFAULT_PROFILE, ...user.profile } };
}

function validateProfile(profile) {
	if (!profile || typeof profile !== "object" || Array.isArray(profile) || Object.keys(profile).some(key => !PROFILE_FIELDS.has(key))) {
		throw new UserStoreError("Profile settings must be a JSON object with supported fields.");
	}
	if (typeof profile.displayName !== "string" || profile.displayName.length > 32) {
		throw new UserStoreError("Display names must be 32 characters or fewer.");
	}
	if (typeof profile.bio !== "string" || profile.bio.length > 160) {
		throw new UserStoreError("Profile bios must be 160 characters or fewer.");
	}
	for (const field of ["avatarUrl", "bannerUrl"]) {
		if (typeof profile[field] !== "string" || profile[field].length > 2048) {
			throw new UserStoreError("Profile image URLs must be 2,048 characters or fewer.");
		}
		if (profile[field]) {
			let url;
			try {
				url = new URL(profile[field]);
			} catch {
				throw new UserStoreError("Profile image URLs must use HTTPS.");
			}
			if (url.protocol !== "https:" || !url.hostname || url.username || url.password) {
				throw new UserStoreError("Profile image URLs must use HTTPS and cannot contain credentials.");
			}
		}
	}
	if (!PROFILE_FONTS.has(profile.font)) throw new UserStoreError("Choose a supported profile font.");
	if (!PROFILE_NAME_CARDS.has(profile.nameCard)) throw new UserStoreError("Choose a supported name card.");
	for (const field of ["accentColor", "secondaryColor"]) {
		if (typeof profile[field] !== "string" || !/^#[0-9a-fA-F]{6}$/.test(profile[field])) {
			throw new UserStoreError("Profile colors must be six-digit hexadecimal colors.");
		}
	}
}

function validateState(state) {
	if (!state || !Array.isArray(state.users) || !Array.isArray(state.sessions) || !Array.isArray(state.audit) || !Array.isArray(state.accountSuggestions) || !Array.isArray(state.chatMessages) || !Array.isArray(state.directMessages) || !Array.isArray(state.notifications)) {
		throw new Error("The user store has an invalid format.");
	}
	if (!state.users.length) throw new Error("The user store contains no accounts.");
	if (state.users.some(user =>
		!user.id ||
		!user.username ||
		!ROLES.has(user.role) ||
		!["active", "suspended"].includes(user.status) ||
		!/^[a-f0-9]{128}$/.test(user.passwordHash) ||
		!/^[a-f0-9]{32}$/.test(user.passwordSalt)
	)) {
		throw new Error("The user store contains an invalid user record.");
	}
	if (state.users.length && !state.users.some(user => user.role === "owner" && user.status === "active")) {
		throw new Error("The user store has no active owner account.");
	}
	if (state.accountSuggestions.some(suggestion =>
		!suggestion ||
		!suggestion.id ||
		typeof suggestion.username !== "string" ||
		typeof suggestion.message !== "string" ||
		typeof suggestion.createdAt !== "string"
	)) {
		throw new Error("The user store contains an invalid account suggestion.");
	}
	if (state.chatMessages.some(message =>
		!message ||
		typeof message.id !== "string" ||
		typeof message.userId !== "string" ||
		typeof message.username !== "string" ||
		!CHAT_CHANNELS_BY_ID.has(message.channelId) ||
		typeof message.text !== "string" ||
		typeof message.createdAt !== "string"
	)) {
		throw new Error("The user store contains an invalid chat message.");
	}
	if (state.directMessages.some(message =>
		!message ||
		typeof message.id !== "string" ||
		typeof message.senderId !== "string" ||
		typeof message.recipientId !== "string" ||
		message.senderId === message.recipientId ||
		typeof message.text !== "string" ||
		typeof message.createdAt !== "string" ||
		(message.readAt !== null && typeof message.readAt !== "string")
	)) {
		throw new Error("The user store contains an invalid direct message.");
	}
	if (state.notifications.some(notification =>
		!notification ||
		typeof notification.id !== "string" ||
		typeof notification.userId !== "string" ||
		typeof notification.title !== "string" ||
		typeof notification.body !== "string" ||
		!["chat", "direct"].includes(notification.type) ||
		(notification.type === "chat" && notification.href !== "/chat.html") ||
		(notification.type === "direct" && (
			typeof notification.senderId !== "string" ||
			notification.href !== `/chat.html?dm=${encodeURIComponent(notification.senderId)}`
		)) ||
		typeof notification.createdAt !== "string" ||
		(notification.readAt !== null && typeof notification.readAt !== "string")
	)) {
		throw new Error("The user store contains an invalid notification.");
	}
}

export class UserStore {
	#filePath;
	#state = { users: [], sessions: [], audit: [], accountSuggestions: [], chatMessages: [], directMessages: [], notifications: [] };
	#writeQueue = Promise.resolve();
	configured = false;

	constructor(filePath) {
		this.#filePath = path.resolve(filePath);
	}

	async initialize(bootstrapUsername, bootstrapPassword) {
		let contents;
		try {
			contents = await readFile(this.#filePath, "utf8");
		} catch (error) {
			if (error.code !== "ENOENT") throw error;
		}

		if (contents !== undefined) {
			this.#state = JSON.parse(contents);
			if (this.#state && !Object.hasOwn(this.#state, "accountSuggestions")) {
				this.#state.accountSuggestions = [];
			}
			if (this.#state && !Object.hasOwn(this.#state, "chatMessages")) {
				this.#state.chatMessages = [];
			}
			for (const message of this.#state?.chatMessages || []) {
				message.channelId ||= "community";
			}
			if (this.#state && !Object.hasOwn(this.#state, "directMessages")) {
				this.#state.directMessages = [];
			}
			if (this.#state && !Object.hasOwn(this.#state, "notifications")) {
				this.#state.notifications = [];
			}
			for (const user of this.#state?.users || []) {
				user.profile = { ...DEFAULT_PROFILE, ...user.profile };
				validateProfile(user.profile);
			}
			validateState(this.#state);
			this.configured = this.#state.users.length > 0;
			await chmod(this.#filePath, 0o600);
			await this.#mutate(state => {
				state.sessions = state.sessions.filter(session => session.expiresAt > Date.now());
			});
			return;
		}

		if (!bootstrapUsername && !bootstrapPassword) return;
		if (!bootstrapUsername || !bootstrapPassword) {
			throw new Error("Set both BOOTSTRAP_OWNER_USERNAME and BOOTSTRAP_OWNER_PASSWORD to initialize the owner account.");
		}
		this.#validateUsername(bootstrapUsername);
		this.#validatePassword(bootstrapPassword);
		const user = await this.#buildUser(bootstrapUsername, bootstrapPassword, "owner");
		this.#state.users.push(user);
		this.#state.audit.push({
			id: randomUUID(),
			action: "owner_bootstrapped",
			targetId: user.id,
			targetUsername: user.username,
			createdAt: new Date().toISOString()
		});
		await this.#persist(this.#state);
		this.configured = true;
	}

	async initializeDevelopmentAccounts() {
		if (this.configured || this.#state.users.length) {
			throw new Error("Development accounts can only be initialized in an empty user store.");
		}
		const credentials = [
			{ username: "test-owner", password: randomBytes(24).toString("base64url"), role: "owner" },
			{ username: "test-admin", password: randomBytes(24).toString("base64url"), role: "admin" }
		];
		const users = await Promise.all(credentials.map(account => this.#buildUser(account.username, account.password, account.role)));
		this.#state.users.push(...users);
		this.#state.audit.push(
			{ id: randomUUID(), action: "owner_bootstrapped", targetId: users[0].id, targetUsername: users[0].username, createdAt: new Date().toISOString() },
			{ id: randomUUID(), action: "test_admin_created", targetId: users[1].id, targetUsername: users[1].username, role: users[1].role, status: users[1].status, createdAt: new Date().toISOString() }
		);
		await this.#persist(this.#state);
		this.configured = true;
		return credentials.map(({ username, password }) => ({ username, password }));
	}

	async authenticate(username, password) {
		const normalizedUsername = typeof username === "string" ? username.trim().toLowerCase() : "";
		const user = this.#state.users.find(candidate => candidate.username.toLowerCase() === normalizedUsername);
		const salt = user ? Buffer.from(user.passwordSalt, "hex") : Buffer.alloc(16);
		const expectedHash = user ? Buffer.from(user.passwordHash, "hex") : Buffer.alloc(PASSWORD_BYTES);
		const actualHash = await scrypt(typeof password === "string" ? password : "", salt, PASSWORD_BYTES, PASSWORD_SCRYPT_OPTIONS);
		const valid = timingSafeEqual(expectedHash, actualHash);
		return valid && user?.status === "active" ? publicUser(user) : null;
	}

	async createSession(userId) {
		const token = randomBytes(32).toString("hex");
		const expiresAt = Date.now() + SESSION_LIFETIME_MS;
		await this.#mutate(state => {
			if (!state.users.some(user => user.id === userId && user.status === "active")) {
				throw new UserStoreError("This account is unavailable.", 401);
			}
			state.sessions = state.sessions.filter(session => session.expiresAt > Date.now());
			state.sessions.push({ tokenHash: hashToken(token), userId, expiresAt });
		});
		return token;
	}

	async getSessionUser(token) {
		if (typeof token !== "string" || !/^[a-f0-9]{64}$/.test(token)) return null;
		const tokenHash = hashToken(token);
		const session = this.#state.sessions.find(candidate => candidate.tokenHash === tokenHash && candidate.expiresAt > Date.now());
		const user = session && this.#state.users.find(candidate => candidate.id === session.userId && candidate.status === "active");
		return user ? publicUser(user) : null;
	}

	async revokeSession(token) {
		if (typeof token !== "string") return;
		const tokenHash = hashToken(token);
		await this.#mutate(state => {
			state.sessions = state.sessions.filter(session => session.tokenHash !== tokenHash);
		});
	}

	listUsers() {
		return this.#state.users.map(publicUser).sort((a, b) => a.username.localeCompare(b.username));
	}

	listAudit(limit = 50) {
		return this.#state.audit.slice(-limit).reverse();
	}

	async suggestAccount(username, message = "") {
		this.#validateUsername(username);
		if (typeof message !== "string" || message.length > 500) {
			throw new UserStoreError("The note must be 500 characters or fewer.");
		}
		const normalizedUsername = username.trim();
		return this.#mutate(state => {
			if (state.users.some(user => user.username.toLowerCase() === normalizedUsername.toLowerCase())) {
				throw new UserStoreError("That username already belongs to an account.", 409);
			}
			const suggestion = {
				id: randomUUID(),
				username: normalizedUsername,
				message: message.trim(),
				createdAt: new Date().toISOString()
			};
			state.accountSuggestions.push(suggestion);
			if (state.accountSuggestions.length > 500) state.accountSuggestions.shift();
			return suggestion;
		});
	}

	listAccountSuggestions() {
		return [...this.#state.accountSuggestions].reverse();
	}

	listChatChannels(user) {
		return CHAT_CHANNELS.filter(channel => !channel.staffOnly || STAFF_ROLES.has(user?.role))
			.map(({ staffOnly, ...channel }) => ({ ...channel }));
	}

	listChatMessages(channelId = "community", user = null, limit = 100) {
		const channel = CHAT_CHANNELS_BY_ID.get(channelId);
		if (!channel) throw new UserStoreError("That chat channel does not exist.", 404);
		this.#requireChannelAccess(channel, user);
		return this.#state.chatMessages.filter(message => message.channelId === channelId)
			.slice(-Math.max(1, Math.min(limit, 500))).map(message => ({
			...message,
			profile: publicUser(this.#state.users.find(user => user.id === message.userId) || {}).profile
		}));
	}

	listDirectConversations(userId) {
		const latestByUser = new Map();
		for (let index = this.#state.directMessages.length - 1; index >= 0; index--) {
			const message = this.#state.directMessages[index];
			if (message.senderId !== userId && message.recipientId !== userId) continue;
			const otherUserId = message.senderId === userId ? message.recipientId : message.senderId;
			if (latestByUser.has(otherUserId)) continue;
			const user = this.#state.users.find(candidate => candidate.id === otherUserId && candidate.status === "active");
			if (!user) continue;
			const unreadCount = this.#state.directMessages.filter(item =>
				item.senderId === otherUserId && item.recipientId === userId && item.readAt === null
			).length;
			latestByUser.set(otherUserId, {
				user: publicUser(user),
				lastMessage: message,
				unreadCount
			});
			if (latestByUser.size === 100) break;
		}
		return [...latestByUser.values()];
	}

	listDirectMessages(userId, otherUserId, limit = 100) {
		this.#requireDirectMessagePartner(userId, otherUserId);
		return this.#state.directMessages
			.filter(message =>
				(message.senderId === userId && message.recipientId === otherUserId) ||
				(message.senderId === otherUserId && message.recipientId === userId)
			)
			.slice(-Math.max(1, Math.min(limit, 500)))
			.map(message => ({
				...message,
				username: this.#state.users.find(user => user.id === message.senderId)?.username || "",
				profile: publicUser(this.#state.users.find(user => user.id === message.senderId) || {}).profile
			}));
	}

	async markDirectMessagesRead(userId, otherUserId) {
		this.#requireDirectMessagePartner(userId, otherUserId);
		const hasUnreadMessages = this.#state.directMessages.some(message =>
			message.senderId === otherUserId && message.recipientId === userId && message.readAt === null
		);
		const hasUnreadNotifications = this.#state.notifications.some(notification =>
			notification.userId === userId && notification.type === "direct" && notification.senderId === otherUserId && notification.readAt === null
		);
		if (!hasUnreadMessages && !hasUnreadNotifications) return;
		return this.#mutate(state => {
			this.#requireDirectMessagePartner(userId, otherUserId);
			const readAt = new Date().toISOString();
			for (const message of state.directMessages) {
				if (message.senderId === otherUserId && message.recipientId === userId && message.readAt === null) {
					message.readAt = readAt;
				}
			}
			for (const notification of state.notifications) {
				if (notification.userId === userId && notification.type === "direct" && notification.senderId === otherUserId && notification.readAt === null) {
					notification.readAt = readAt;
				}
			}
		});
	}

	listNotifications(userId, limit = 500) {
		return this.#state.notifications
			.filter(notification => notification.userId === userId)
			.sort((a, b) => b.createdAt.localeCompare(a.createdAt))
			.slice(0, Math.max(1, Math.min(limit, 500)));
	}

	countUnreadNotifications(userId) {
		return this.#state.notifications.filter(notification => notification.userId === userId && notification.readAt === null).length;
	}

	async markNotificationRead(userId, notificationId) {
		return this.#mutate(state => {
			const notification = state.notifications.find(item => item.id === notificationId && item.userId === userId);
			if (!notification) throw new UserStoreError("Notification not found.", 404);
			notification.readAt ||= new Date().toISOString();
			return notification;
		});
	}

	async markAllNotificationsRead(userId) {
		return this.#mutate(state => {
			const readAt = new Date().toISOString();
			for (const notification of state.notifications) {
				if (notification.userId === userId && notification.readAt === null) notification.readAt = readAt;
			}
			return state.notifications.filter(notification => notification.userId === userId && notification.readAt === null).length;
		});
	}

	async addChatMessage(user, text, channelId = "community") {
		if (typeof text !== "string" || !text.trim()) {
			throw new UserStoreError("Enter a message.");
		}
		if (text.length > 2000) {
			throw new UserStoreError("Messages must be 2,000 characters or fewer.");
		}
		const channel = CHAT_CHANNELS_BY_ID.get(channelId);
		if (!channel) throw new UserStoreError("That chat channel does not exist.", 404);
		this.#requireChannelAccess(channel, user);
		if (channel.readOnly) throw new UserStoreError("This channel is read-only.", 403);
		const message = {
			id: randomUUID(),
			userId: user.id,
			username: user.username,
			role: user.role,
			channelId,
			text: text.trim(),
			createdAt: new Date().toISOString()
		};
		return this.#mutate(state => {
			state.chatMessages.push(message);
			if (state.chatMessages.length > 500) state.chatMessages.splice(0, state.chatMessages.length - 500);
			const author = state.users.find(candidate => candidate.id === user.id);
			for (const recipient of state.users) {
				if (recipient.id === user.id || recipient.status !== "active" ||
					(channel.staffOnly && !STAFF_ROLES.has(recipient.role))) continue;
				state.notifications.push({
					id: randomUUID(),
					userId: recipient.id,
					title: `New message from ${user.username}`,
					body: message.text.slice(0, 180),
					type: "chat",
					href: "/chat.html",
					createdAt: message.createdAt,
					readAt: null
				});
				const recipientNotifications = state.notifications.filter(item => item.userId === recipient.id);
				if (recipientNotifications.length > 500) {
					const removeIds = new Set(recipientNotifications.slice(0, recipientNotifications.length - 500).map(item => item.id));
					state.notifications = state.notifications.filter(item => !removeIds.has(item.id));
				}
			}
			return { ...message, profile: { ...DEFAULT_PROFILE, ...author?.profile } };
		});
	}

	async addDirectMessage(user, recipientId, text) {
		if (typeof text !== "string" || !text.trim()) {
			throw new UserStoreError("Enter a message.");
		}
		if (text.length > 2000) {
			throw new UserStoreError("Messages must be 2,000 characters or fewer.");
		}
		const message = {
			id: randomUUID(),
			senderId: user.id,
			recipientId,
			text: text.trim(),
			createdAt: new Date().toISOString(),
			readAt: null
		};
		return this.#mutate(state => {
			this.#requireDirectMessagePartner(user.id, recipientId);
			state.directMessages.push(message);
			if (state.directMessages.length > 10000) {
				state.directMessages.splice(0, state.directMessages.length - 10000);
			}
			state.notifications.push({
				id: randomUUID(),
				userId: recipientId,
				senderId: user.id,
				title: `New direct message from ${user.username}`,
				body: message.text.slice(0, 180),
				type: "direct",
				href: `/chat.html?dm=${encodeURIComponent(user.id)}`,
				createdAt: message.createdAt,
				readAt: null
			});
			const recipientNotifications = state.notifications.filter(item => item.userId === recipientId);
			if (recipientNotifications.length > 500) {
				const removeIds = new Set(recipientNotifications.slice(0, recipientNotifications.length - 500).map(item => item.id));
				state.notifications = state.notifications.filter(item => !removeIds.has(item.id));
			}
			return {
				...message,
				username: user.username,
				profile: { ...DEFAULT_PROFILE, ...user.profile }
			};
		});
	}

	async updateProfile(userId, changes) {
		if (!changes || typeof changes !== "object" || Array.isArray(changes)) {
			throw new UserStoreError("Provide profile settings as a JSON object.");
		}
		const keys = Object.keys(changes);
		if (!keys.length || keys.some(key => !PROFILE_FIELDS.has(key))) {
			throw new UserStoreError("Profile settings contain unsupported fields.");
		}
		return this.#mutate(state => {
			const user = state.users.find(candidate => candidate.id === userId);
			if (!user) throw new UserStoreError("Account not found.", 404);
			const profile = { ...DEFAULT_PROFILE, ...user.profile, ...changes };
			validateProfile(profile);
			profile.displayName = profile.displayName.trim();
			profile.bio = profile.bio.trim();
			profile.avatarUrl = profile.avatarUrl.trim();
			profile.bannerUrl = profile.bannerUrl.trim();
			validateProfile(profile);
			user.profile = profile;
			return publicUser(user);
		});
	}

	async createUser(username, password, role, actor) {
		this.#validateUsername(username);
		this.#validatePassword(password);
		if (!ROLES.has(role) || role === "owner") throw new UserStoreError("Choose a valid account role.");
		const user = await this.#buildUser(username.trim(), password, role);
		return this.#mutate(state => {
			if (state.users.some(candidate => candidate.username.toLowerCase() === user.username.toLowerCase())) {
				throw new UserStoreError("That username is already in use.", 409);
			}
			state.users.push(user);
			const welcomeMessage = {
				id: randomUUID(),
				userId: user.id,
				username: "Welcome",
				role: "system",
				channelId: "welcome",
				text: `${user.username} just joined the community.`,
				createdAt: user.createdAt,
				system: true
			};
			state.chatMessages.push(welcomeMessage);
			if (state.chatMessages.length > 500) state.chatMessages.splice(0, state.chatMessages.length - 500);
			this.#recordAudit(state, actor, "user_created", user);
			return publicUser(user);
		});
	}

	async updateUser(userId, changes, actor) {
		return this.#mutate(state => {
			const user = state.users.find(candidate => candidate.id === userId);
			if (!user) throw new UserStoreError("Account not found.", 404);
			if (Object.hasOwn(changes, "role")) {
				if (!ROLES.has(changes.role)) throw new UserStoreError("Choose a valid account role.");
				user.role = changes.role;
			}
			if (Object.hasOwn(changes, "status")) {
				if (!["active", "suspended"].includes(changes.status)) throw new UserStoreError("Choose a valid account status.");
				user.status = changes.status;
			}
			if (!state.users.some(candidate => candidate.role === "owner" && candidate.status === "active")) {
				throw new UserStoreError("At least one active owner account must remain.", 409);
			}
			state.sessions = state.sessions.filter(session => session.userId !== user.id || user.status === "active");
			this.#recordAudit(state, actor, "user_updated", user);
			return publicUser(user);
		});
	}

	async #buildUser(username, password, role) {
		const salt = randomBytes(16);
		const passwordHash = await scrypt(password, salt, PASSWORD_BYTES, PASSWORD_SCRYPT_OPTIONS);
		return {
			id: randomUUID(),
			username: username.trim(),
			role,
			status: "active",
			createdAt: new Date().toISOString(),
			profile: { ...DEFAULT_PROFILE },
			passwordSalt: salt.toString("hex"),
			passwordHash: passwordHash.toString("hex")
		};
	}

	#validateUsername(username) {
		if (typeof username !== "string" || !USERNAME_PATTERN.test(username.trim())) {
			throw new UserStoreError("Usernames must be 3-32 letters, numbers, dots, underscores, or hyphens.");
		}
	}

	#validatePassword(password) {
		if (typeof password !== "string" || password.length < 12 || Buffer.byteLength(password) > 128) {
			throw new UserStoreError("Passwords must be at least 12 characters and no more than 128 bytes.");
		}
	}

	#requireDirectMessagePartner(userId, otherUserId) {
		if (typeof otherUserId !== "string" || otherUserId === userId) {
			throw new UserStoreError("Choose another member to message.");
		}
		const partner = this.#state.users.find(user => user.id === otherUserId && user.status === "active");
		if (!partner) throw new UserStoreError("That account is unavailable.", 404);
	}

	#requireChannelAccess(channel, user) {
		if (channel.staffOnly && !STAFF_ROLES.has(user?.role)) {
			throw new UserStoreError("You do not have permission to access this channel.", 403);
		}
	}

	#recordAudit(state, actor, action, target) {
		state.audit.push({
			id: randomUUID(),
			actorId: actor.id,
			actorUsername: actor.username,
			action,
			targetId: target.id,
			targetUsername: target.username,
			role: target.role,
			status: target.status,
			createdAt: new Date().toISOString()
		});
		if (state.audit.length > 500) state.audit.splice(0, state.audit.length - 500);
	}

	#mutate(operation) {
		const result = this.#writeQueue.then(async () => {
			const nextState = structuredClone(this.#state);
			const resolvedValue = await operation(nextState);
			await this.#persist(nextState);
			this.#state = nextState;
			return resolvedValue;
		});
		this.#writeQueue = result.catch(() => {});
		return result;
	}

	async #persist(state) {
		await mkdir(path.dirname(this.#filePath), { recursive: true, mode: 0o700 });
		const temporaryPath = `${this.#filePath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
		try {
			await writeFile(temporaryPath, `${JSON.stringify(state, null, 2)}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" });
			await rename(temporaryPath, this.#filePath);
		} finally {
			await rm(temporaryPath, { force: true });
		}
	}
}

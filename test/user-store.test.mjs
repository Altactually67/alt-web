import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { UserStore } from "../src/user-store.mjs";

const ownerPassword = "correct horse 		2 staple";

test("owner bootstrap, account creation, and session revocation persist safely", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-users-"));
	t.after(() => rm(directory, { recursive:true, force:true }));
	const storePath = path.join(directory, "users.json");
	const store = new UserStore(storePath);

	await store.initialize();
	assert.equal(store.configured, false);
	await store.initialize("site-owner", ownerPassword);
	assert.equal(store.configured, true);

	const owner = store.listUsers()[0];
	assert.equal(owner.role, "owner");
	assert.equal(await store.authenticate(owner.username, "incorrect password"), null);
	assert.equal((await store.authenticate(owner.username, ownerPassword)).id, owner.id);

	const member = await store.createUser("movie-member", "member password 123", "member", owner);
	const token = await store.createSession(member.id);
	assert.equal((await store.getSessionUser(token)).id, member.id);

	await store.updateUser(member.id, { status:"suspended" }, owner);
	assert.equal(await store.getSessionUser(token), null);
	assert.equal(await store.authenticate(member.username, "member password 123"), null);
	await assert.rejects(store.updateUser(owner.id, { status:"suspended" }, owner), /At least one active owner/);

	const fileStats = await stat(storePath);
	assert.equal(fileStats.mode & 0o777, 0o600);
});

test("development startup creates an owner and a test admin with generated credentials", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-dev-users-"));
	t.after(() => rm(directory, { recursive:true, force:true }));
	const store = new UserStore(path.join(directory, "users.json"));
	await store.initialize();

	const credentials = await store.initializeDevelopmentAccounts();
	const adminCredentials = credentials.find(account => account.username === "test-admin");
	assert.ok(adminCredentials);
	assert.ok(adminCredentials.password.length >= 24);
	assert.equal((await store.authenticate(adminCredentials.username, adminCredentials.password)).role, "admin");
	assert.equal(store.listUsers().find(user => user.username === "test-owner").role, "owner");
	await assert.rejects(store.initializeDevelopmentAccounts(), /empty user store/);
});

test("account suggestions persist and reject invalid or existing usernames", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-suggestions-"));
	t.after(() => rm(directory, { recursive:true, force:true }));
	const storePath = path.join(directory, "users.json");
	const store = new UserStore(storePath);
	await store.initialize("site-owner", ownerPassword);

	const owner = store.listUsers()[0];
	const suggestion = await store.suggestAccount("new-member", "I need access for class.");
	assert.equal(suggestion.username, "new-member");
	assert.equal(suggestion.message, "I need access for class.");
	assert.deepEqual(store.listAccountSuggestions(), [suggestion]);
	await assert.rejects(store.suggestAccount(owner.username), /already belongs to an account/);
	await assert.rejects(store.suggestAccount("bad username"), /Usernames must be/);
	await assert.rejects(store.suggestAccount("another-user", "x".repeat(501)), /500 characters/);

	const restoredStore = new UserStore(storePath);
	await restoredStore.initialize();
	assert.deepEqual(restoredStore.listAccountSuggestions(), [suggestion]);

	const legacyState = JSON.parse(await readFile(storePath, "utf8"));
	delete legacyState.accountSuggestions;
	delete legacyState.directMessages;
	delete legacyState.notifications;
	await writeFile(storePath, JSON.stringify(legacyState));
	const migratedStore = new UserStore(storePath);
	await migratedStore.initialize();
	assert.deepEqual(migratedStore.listAccountSuggestions(), []);
	assert.deepEqual(migratedStore.listNotifications(migratedStore.listUsers()[0].id), []);
	assert.equal(migratedStore.listUsers()[0].profile.font, "system");
});
test("chat messages persist with account context and a bounded history", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-chat-"));
	t.after(() => rm(directory, { recursive:true, force:true }));
	const storePath = path.join(directory, "users.json");
	const store = new UserStore(storePath);
	await store.initialize("site-owner", ownerPassword);
	const owner = store.listUsers()[0];
	const member = await store.createUser("chat-member", "member password 123", "member", owner);

	const message = await store.addChatMessage(owner, "Hello from the community.");
	assert.equal(message.username, owner.username);
	assert.equal(message.text, "Hello from the community.");
	assert.deepEqual(store.listChatMessages(), [message]);
	const [notification] = store.listNotifications(member.id);
	assert.equal(notification.title, `New message from ${owner.username}`);
	assert.equal(notification.body, message.text);
	assert.equal(notification.href, "/chat.html");
	assert.equal(store.countUnreadNotifications(member.id), 1);
	assert.deepEqual(store.listNotifications(owner.id), []);
	const readNotification = await store.markNotificationRead(member.id, notification.id);
	assert.ok(readNotification.readAt);
	assert.equal(store.countUnreadNotifications(member.id), 0);
	const reply = await store.addChatMessage(member, "Reply to the community.");
	assert.equal(store.countUnreadNotifications(owner.id), 1);
	assert.equal(await store.markAllNotificationsRead(owner.id), 0);
	assert.equal(store.countUnreadNotifications(owner.id), 0);
	await assert.rejects(store.addChatMessage(owner, " "), /Enter a message/);
	await assert.rejects(store.addChatMessage(owner, "x".repeat(2001)), /2,000 characters/);

	const restoredStore = new UserStore(storePath);
	await restoredStore.initialize();
	assert.deepEqual(restoredStore.listChatMessages(), [message, reply]);
	assert.equal(restoredStore.listNotifications(member.id)[0].readAt, readNotification.readAt);
});

test("categorized channels enforce welcome and moderator-only access", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-channels-"));
	t.after(() => rm(directory, { recursive: true, force: true }));
	const store = new UserStore(path.join(directory, "users.json"));
	await store.initialize("site-owner", ownerPassword);
	const owner = store.listUsers()[0];
	const member = await store.createUser("channel-member", "member password 123", "member", owner);
	const moderator = await store.createUser("channel-mod", "moderator password 123", "moderator", owner);

	const memberChannels = store.listChatChannels(member);
	assert.ok(memberChannels.some(channel => channel.category === "Topics" && channel.id === "gaming"));
	assert.ok(memberChannels.some(channel => channel.id === "bot"));
	assert.ok(!memberChannels.some(channel => channel.id === "mod"));
	assert.ok(store.listChatChannels(moderator).some(channel => channel.id === "mod"));
	assert.match(store.listChatMessages("welcome", member)[0].text, /channel-member just joined/);

	await assert.rejects(store.listChatMessages("mod", member), /permission to access/);
	await assert.rejects(store.addChatMessage(member, "Can I send this?", "mod"), /permission to access/);
	await assert.rejects(store.addChatMessage(member, "Not here.", "welcome"), /read-only/);

	const staffMessage = await store.addChatMessage(owner, "Staff-only discussion.", "mod");
	assert.equal(staffMessage.channelId, "mod");
	assert.deepEqual(store.listChatMessages("mod", moderator).map(message => message.text), [staffMessage.text]);
	assert.equal(store.listNotifications(member.id).length, 0);
});

test("direct messages are private, persistent, and notify only the recipient", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-dms-"));
	t.after(() => rm(directory, { recursive:true, force:true }));
	const storePath = path.join(directory, "users.json");
	const store = new UserStore(storePath);
	await store.initialize("site-owner", ownerPassword);
	const owner = store.listUsers()[0];
	const member = await store.createUser("dm-member", "member password 123", "member", owner);
	const otherMember = await store.createUser("dm-other", "another password 123", "member", owner);

	const message = await store.addDirectMessage(owner, member.id, "A private hello.");
	assert.equal(message.senderId, owner.id);
	assert.equal(message.recipientId, member.id);
	assert.equal(message.text, "A private hello.");
	assert.equal(store.listDirectConversations(owner.id)[0].user.id, member.id);
	assert.equal(store.listDirectConversations(member.id)[0].unreadCount, 1);
	assert.deepEqual(store.listDirectMessages(owner.id, member.id).map(item => item.text), [message.text]);
	assert.deepEqual(store.listDirectMessages(owner.id, otherMember.id), []);
	const [notification] = store.listNotifications(member.id);
	assert.equal(notification.type, "direct");
	assert.equal(notification.href, `/chat.html?dm=${owner.id}`);
	assert.equal(store.countUnreadNotifications(member.id), 1);
	assert.equal(store.listNotifications(owner.id).length, 0);

	await store.markDirectMessagesRead(member.id, owner.id);
	assert.equal(store.listDirectConversations(member.id)[0].unreadCount, 0);
	assert.equal(store.countUnreadNotifications(member.id), 0);
	await assert.rejects(store.addDirectMessage(owner, owner.id, "Self message."), /another member/);
	await assert.rejects(store.addDirectMessage(owner, member.id, "x".repeat(2001)), /2,000 characters/);

	const restoredStore = new UserStore(storePath);
	await restoredStore.initialize();
	assert.deepEqual(restoredStore.listDirectMessages(owner.id, member.id).map(item => item.text), [message.text]);
	assert.ok(restoredStore.listNotifications(member.id)[0].readAt);
});

test("profile customization persists and is reflected in existing chat messages", async t => {
	const directory = await mkdtemp(path.join(os.tmpdir(), "alt-web-profiles-"));
	t.after(() => rm(directory, { recursive:true, force:true }));
	const storePath = path.join(directory, "users.json");
	const store = new UserStore(storePath);
	await store.initialize("site-owner", ownerPassword);
	const owner = store.listUsers()[0];

	const message = await store.addChatMessage(owner, "Profile preview.");
	const updated = await store.updateProfile(owner.id, {
		displayName: "  Pixel Pilot  ",
		bio: "  Here to chat.  ",
		avatarUrl: "https://images.example/avatar.gif",
		bannerUrl: "https://images.example/banner.webp",
		font: "rounded",
		nameCard: "aurora",
		accentColor: "#123abc",
		secondaryColor: "#fedcba"
	});

	assert.equal(updated.profile.displayName, "Pixel Pilot");
	assert.equal(updated.profile.bio, "Here to chat.");
	assert.equal(store.listChatMessages()[0].profile.nameCard, "aurora");
	assert.equal(store.listChatMessages()[0].profile.avatarUrl, "https://images.example/avatar.gif");
	assert.equal(message.text, "Profile preview.");
	await assert.rejects(store.updateProfile(owner.id, { avatarUrl: "data:image/gif;base64,AAAA" }), /HTTPS/);
	await assert.rejects(store.updateProfile(owner.id, { font: "custom" }), /supported profile font/);

	const restoredStore = new UserStore(storePath);
	await restoredStore.initialize();
	assert.equal(restoredStore.listUsers()[0].profile.accentColor, "#123abc");
	assert.equal(restoredStore.listChatMessages()[0].profile.displayName, "Pixel Pilot");
});

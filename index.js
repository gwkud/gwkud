require('dotenv').config();
const express = require('express');
const { Client, GatewayIntentBits, REST, Routes, SlashCommandBuilder, EmbedBuilder } = require('discord.js');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

// ─── Config ───────────────────────────────────────────────
const PORT = process.env.API_PORT || 3000;
const DISCORD_TOKEN = process.env.DISCORD_TOKEN;
const ADMIN_ID = process.env.BOT_ADMIN_ID;

// ─── Database ─────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'keys.db'));
db.pragma('journal_mode = WAL');
db.exec(`
    CREATE TABLE IF NOT EXISTS keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key TEXT UNIQUE NOT NULL,
        hwid TEXT DEFAULT NULL,
        status TEXT DEFAULT 'active',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME DEFAULT NULL,
        note TEXT DEFAULT NULL
    )
`);

// ─── Key Generation ───────────────────────────────────────
function generateKey() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const segments = [];
    for (let i = 0; i < 4; i++) {
        let seg = '';
        for (let j = 0; j < 4; j++) {
            seg += chars[crypto.randomInt(chars.length)];
        }
        segments.push(seg);
    }
    return segments.join('-');
}

function parseDuration(str) {
    if (!str) return undefined;
    if (str.toLowerCase() === 'lifetime') return null; // null = never expires
    const match = str.match(/^(\d+)([dhm])$/i);
    if (!match) return undefined; // invalid format
    const num = parseInt(match[1]);
    const unit = match[2].toLowerCase();
    const ms = { d: 86400000, h: 3600000, m: 60000 };
    return num * (ms[unit] || 0);
}

// ─── Database Functions ───────────────────────────────────
function createKey(duration, note) {
    const key = generateKey();
    let expiresAt = null;

    if (duration) {
        const ms = parseDuration(duration);
        if (ms === undefined) return null; // invalid duration
        if (ms !== null) {
            expiresAt = new Date(Date.now() + ms).toISOString();
        }
    }

    db.prepare('INSERT INTO keys (key, expires_at, note) VALUES (?, ?, ?)').run(key, expiresAt, note || null);
    return { key, expiresAt };
}

function verifyKey(key, hwid) {
    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);

    if (!row) return { valid: false, status: 'not_found', message: 'Key not found' };
    if (row.status === 'revoked') return { valid: false, status: 'revoked', message: 'Key has been revoked' };

    if (row.expires_at && new Date(row.expires_at) < new Date()) {
        db.prepare("UPDATE keys SET status = 'expired' WHERE key = ?").run(key);
        return { valid: false, status: 'expired', message: 'Key has expired' };
    }

    if (row.hwid && row.hwid !== hwid) {
        return { valid: false, status: 'hwid_mismatch', message: 'Key is bound to another machine' };
    }

    // Bind HWID on first use
    if (!row.hwid && hwid) {
        db.prepare('UPDATE keys SET hwid = ? WHERE key = ?').run(hwid, key);
    }

    return { valid: true, status: 'ok', message: 'Key verified successfully' };
}

function revokeKey(key) {
    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
    if (!row) return false;
    db.prepare("UPDATE keys SET status = 'revoked' WHERE key = ?").run(key);
    return true;
}

function resetHwid(key) {
    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
    if (!row) return false;
    db.prepare('UPDATE keys SET hwid = NULL WHERE key = ?').run(key);
    return true;
}

function deleteKey(key) {
    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
    if (!row) return false;
    db.prepare('DELETE FROM keys WHERE key = ?').run(key);
    return true;
}

function listKeys() {
    return db.prepare('SELECT * FROM keys ORDER BY created_at DESC LIMIT 25').all();
}

function getKeyInfo(key) {
    return db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
}

// ─── Express API ──────────────────────────────────────────
const app = express();
app.use(express.json());

app.post('/api/verify', (req, res) => {
    try {
        const { key, hwid } = req.body;
        if (!key || !hwid) {
            return res.json({ valid: false, status: 'error', message: 'Missing key or hwid' });
        }
        const result = verifyKey(key.toUpperCase().trim(), hwid.trim());
        res.json(result);
    } catch (err) {
        console.error('Verify error:', err);
        res.json({ valid: false, status: 'error', message: 'Server error' });
    }
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', keys: db.prepare('SELECT COUNT(*) as count FROM keys').get().count });
});

app.listen(PORT, () => {
    console.log(`[API] Server running on http://localhost:${PORT}`);
});

// ─── Discord Bot ──────────────────────────────────────────
const client = new Client({ intents: [GatewayIntentBits.Guilds] });

client.once('ready', async () => {
    console.log(`[BOT] Logged in as ${client.user.tag}`);

    // Register slash commands
    const commands = [
        new SlashCommandBuilder()
            .setName('createkey')
            .setDescription('Create a new license key')
            .addStringOption(opt =>
                opt.setName('duration')
                    .setDescription('Duration: 1h, 1d, 7d, 30d, lifetime')
                    .setRequired(true)
                    .addChoices(
                        { name: '1 Hour', value: '1h' },
                        { name: '1 Day', value: '1d' },
                        { name: '7 Days', value: '7d' },
                        { name: '30 Days', value: '30d' },
                        { name: 'Lifetime', value: 'lifetime' }
                    ))
            .addStringOption(opt =>
                opt.setName('note')
                    .setDescription('Optional note (e.g. username)')
                    .setRequired(false)),

        new SlashCommandBuilder()
            .setName('revokekey')
            .setDescription('Revoke a license key')
            .addStringOption(opt =>
                opt.setName('key')
                    .setDescription('The key to revoke')
                    .setRequired(true)),

        new SlashCommandBuilder()
            .setName('deletekey')
            .setDescription('Permanently delete a key')
            .addStringOption(opt =>
                opt.setName('key')
                    .setDescription('The key to delete')
                    .setRequired(true)),

        new SlashCommandBuilder()
            .setName('listkeys')
            .setDescription('List all license keys'),

        new SlashCommandBuilder()
            .setName('keyinfo')
            .setDescription('Get info about a specific key')
            .addStringOption(opt =>
                opt.setName('key')
                    .setDescription('The key to look up')
                    .setRequired(true)),

        new SlashCommandBuilder()
            .setName('resetkey')
            .setDescription('Reset HWID binding for a key')
            .addStringOption(opt =>
                opt.setName('key')
                    .setDescription('The key to reset')
                    .setRequired(true)),
    ];

    try {
        const rest = new REST().setToken(DISCORD_TOKEN);
        await rest.put(
            Routes.applicationCommands(client.user.id),
            { body: commands.map(c => c.toJSON()) }
        );
        console.log('[BOT] Slash commands registered');
    } catch (err) {
        console.error('[BOT] Failed to register commands:', err);
    }
});

client.on('interactionCreate', async interaction => {
    if (!interaction.isChatInputCommand()) return;

    // Admin check — only your Discord account can use these commands
    if (ADMIN_ID && interaction.user.id !== ADMIN_ID) {
        return interaction.reply({ content: '❌ You are not authorized to use this command.', ephemeral: true });
    }

    const { commandName } = interaction;

    try {
        // ── /createkey ────────────────────────────────────
        if (commandName === 'createkey') {
            const duration = interaction.options.getString('duration');
            const note = interaction.options.getString('note');

            const result = createKey(duration, note);
            if (!result) {
                return interaction.reply({
                    content: '❌ Invalid duration format. Use: `1h`, `1d`, `7d`, `30d`, `lifetime`',
                    ephemeral: true
                });
            }

            const embed = new EmbedBuilder()
                .setTitle('🔑 Key Created')
                .setColor(0x00ff00)
                .addFields(
                    { name: 'Key', value: `\`\`\`${result.key}\`\`\``, inline: false },
                    { name: 'Duration', value: duration, inline: true },
                    { name: 'Expires', value: result.expiresAt ? `<t:${Math.floor(new Date(result.expiresAt).getTime() / 1000)}:R>` : '`Never`', inline: true },
                )
                .setTimestamp();

            if (note) embed.addFields({ name: 'Note', value: note, inline: true });

            return interaction.reply({ embeds: [embed], ephemeral: true });
        }

        // ── /revokekey ────────────────────────────────────
        if (commandName === 'revokekey') {
            const key = interaction.options.getString('key').toUpperCase().trim();
            const success = revokeKey(key);

            if (!success) return interaction.reply({ content: '❌ Key not found.', ephemeral: true });
            return interaction.reply({ content: `✅ Key \`${key}\` has been **revoked**.`, ephemeral: true });
        }

        // ── /deletekey ────────────────────────────────────
        if (commandName === 'deletekey') {
            const key = interaction.options.getString('key').toUpperCase().trim();
            const success = deleteKey(key);

            if (!success) return interaction.reply({ content: '❌ Key not found.', ephemeral: true });
            return interaction.reply({ content: `🗑️ Key \`${key}\` has been **deleted**.`, ephemeral: true });
        }

        // ── /listkeys ────────────────────────────────────
        if (commandName === 'listkeys') {
            const keys = listKeys();

            if (keys.length === 0) {
                return interaction.reply({ content: '📭 No keys found. Use `/createkey` to create one.', ephemeral: true });
            }

            const statusEmoji = { active: '🟢', revoked: '🔴', expired: '🟡' };

            const lines = keys.map(k => {
                const emoji = statusEmoji[k.status] || '⚪';
                const hwid = k.hwid ? '🔒' : '🔓';
                return `${emoji} \`${k.key}\` ${hwid} **${k.status}**`;
            });

            const embed = new EmbedBuilder()
                .setTitle('📋 License Keys')
                .setColor(0x5865f2)
                .setDescription(lines.join('\n'))
                .setFooter({ text: `Showing ${keys.length} key(s)` })
                .setTimestamp();

            return interaction.reply({ embeds: [embed], ephemeral: true });
        }

        // ── /keyinfo ──────────────────────────────────────
        if (commandName === 'keyinfo') {
            const key = interaction.options.getString('key').toUpperCase().trim();
            const info = getKeyInfo(key);

            if (!info) return interaction.reply({ content: '❌ Key not found.', ephemeral: true });

            const statusColor = { active: 0x00ff00, revoked: 0xff0000, expired: 0xffaa00 };

            const embed = new EmbedBuilder()
                .setTitle('🔍 Key Details')
                .setColor(statusColor[info.status] || 0x888888)
                .addFields(
                    { name: 'Key', value: `\`\`\`${info.key}\`\`\``, inline: false },
                    { name: 'Status', value: `**${info.status}**`, inline: true },
                    { name: 'HWID', value: info.hwid ? `\`${info.hwid.substring(0, 16)}...\`` : '`Not bound`', inline: true },
                    { name: 'Created', value: `<t:${Math.floor(new Date(info.created_at).getTime() / 1000)}:R>`, inline: true },
                    { name: 'Expires', value: info.expires_at ? `<t:${Math.floor(new Date(info.expires_at).getTime() / 1000)}:R>` : '`Never`', inline: true },
                )
                .setTimestamp();

            if (info.note) embed.addFields({ name: 'Note', value: info.note, inline: true });

            return interaction.reply({ embeds: [embed], ephemeral: true });
        }

        // ── /resetkey ─────────────────────────────────────
        if (commandName === 'resetkey') {
            const key = interaction.options.getString('key').toUpperCase().trim();
            const success = resetHwid(key);

            if (!success) return interaction.reply({ content: '❌ Key not found.', ephemeral: true });
            return interaction.reply({ content: `✅ HWID reset for key \`${key}\`. It can now be used on a new machine.`, ephemeral: true });
        }

    } catch (err) {
        console.error(`[BOT] Command error (${commandName}):`, err);
        if (interaction.replied || interaction.deferred) {
            await interaction.followUp({ content: '❌ An error occurred.', ephemeral: true });
        } else {
            await interaction.reply({ content: '❌ An error occurred.', ephemeral: true });
        }
    }
});

client.login(DISCORD_TOKEN);

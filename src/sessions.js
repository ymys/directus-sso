// Renewing and revoking the sessions this extension issues.
//
// The Keycloak login signs its own refresh token (30 days) and keeps no row in
// `directus_sessions`, so core's /auth/refresh refuses it every time. /refresh here is
// where that token can be exchanged.
//
// Such a token cannot be deleted one by one, so an admin revokes a person's sessions as
// a whole: /revoke-sessions stores a cut-off, and /refresh refuses every token issued
// up to that second. An access token already handed out still works until it expires,
// since Directus checks those by signature alone.

import jwt from 'jsonwebtoken';

const CUTOFF_TABLE = 'sso_session_cutoffs';
const DAY_SECONDS = 24 * 60 * 60;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const nowSeconds = () => Math.floor(Date.now() / 1000);

/** How long a session's tokens last, in seconds: SSO_ACCESS_TOKEN_DAYS (7) and SSO_REFRESH_TOKEN_DAYS (30). */
export function tokenLifetimes(env) {
	const days = (value, fallback) => {
		if (value === undefined || value === null || value === '' || typeof value === 'boolean') return fallback;
		const n = Number(value);
		return Number.isFinite(n) && n > 0 ? n : fallback;
	};
	return {
		access: Math.max(1, Math.round(days(env.SSO_ACCESS_TOKEN_DAYS, 7) * DAY_SECONDS)),
		refresh: Math.max(1, Math.round(days(env.SSO_REFRESH_TOKEN_DAYS, 30) * DAY_SECONDS)),
	};
}

/**
 * `endKeycloakSessions(user)` signs the person out of Keycloak and answers whether it did.
 * Errors carry `code` rather than an `errors` list, which the global interceptor would
 * turn into an HTML page.
 */
export function registerSessionRoutes(router, { env, logger, database, defaultRoleId, lifetimes = tokenLifetimes(env), endKeycloakSessions }) {
	let tableReady = null;

	function ensureCutoffTable() {
		if (!tableReady) {
			tableReady = (async () => {
				if (await database.schema.hasTable(CUTOFF_TABLE)) return;
				try {
					await database.schema.createTable(CUTOFF_TABLE, (table) => {
						table.string('user_id', 36).primary();
						// Epoch seconds, as a token's own `iat`: no time zone to get wrong.
						table.bigInteger('revoked_at').notNullable();
						table.string('revoked_by', 36);
					});
					logger.info(`[SSO] Created table ${CUTOFF_TABLE}`);
				} catch (error) {
					// Another instance may have made it in the meantime.
					if (!(await database.schema.hasTable(CUTOFF_TABLE))) throw error;
				}
			})();
			// A failed try is not kept: the next request tries again.
			tableReady.catch(() => { tableReady = null; });
		}
		return tableReady;
	}
	ensureCutoffTable().catch((error) => logger.error(`[SSO] Failed to ensure ${CUTOFF_TABLE}: ${error.message}`));

	// Exchange a refresh token from this extension for a new pair.
	router.post('/refresh', async (req, res) => {
		const token = req.body?.refresh_token;
		if (typeof token !== 'string' || !token) {
			return res.status(400).json({ error: 'refresh_token is required', code: 'MISSING_REFRESH_TOKEN' });
		}

		let claims;
		try {
			claims = jwt.verify(token, env.SECRET, {
				issuer: 'directus',
				algorithms: ['HS256'],
				// By its age as well as its own expiry, so a shorter setting also holds for tokens already out.
				maxAge: lifetimes.refresh,
			});
		} catch (error) {
			return res.status(401).json({ error: 'Invalid or expired refresh token', code: 'INVALID_REFRESH_TOKEN' });
		}
		if (claims.type !== 'refresh' || !claims.id || !claims.iat) {
			return res.status(401).json({ error: 'Not a refresh token', code: 'INVALID_REFRESH_TOKEN' });
		}

		try {
			// Taken before the cut-off is read, so a revocation made meanwhile covers the new pair too.
			const issuedAt = nowSeconds();
			await ensureCutoffTable();

			const user = await database('directus_users').select('id', 'role', 'status').where({ id: claims.id }).first();
			if (!user || user.status !== 'active') {
				return res.status(401).json({ error: 'User is not active', code: 'USER_NOT_ACTIVE' });
			}

			const cutoff = await database(CUTOFF_TABLE).select('revoked_at').where({ user_id: user.id }).first();
			if (cutoff && claims.iat <= Number(cutoff.revoked_at)) {
				return res.status(401).json({ error: 'Session has been revoked', code: 'SESSION_REVOKED' });
			}

			const sign = (payload, expiresIn) =>
				jwt.sign({ ...payload, iat: issuedAt }, env.SECRET, { expiresIn, issuer: 'directus' });

			res.setHeader('Cache-Control', 'no-store');
			return res.json({
				data: {
					// The same claims the Keycloak callback signs.
					access_token: sign(
						{ id: user.id, role: user.role || defaultRoleId, app_access: true, admin_access: false },
						lifetimes.access
					),
					refresh_token: sign({ id: user.id, type: 'refresh' }, lifetimes.refresh),
					// Milliseconds, as core's /auth/refresh answers.
					expires: lifetimes.access * 1000,
				},
			});
		} catch (error) {
			// Not a refusal: the client should keep its session and try again.
			logger.error(`[SSO] Refresh failed: ${error.message}`);
			return res.status(503).json({ error: 'Could not refresh the session', code: 'REFRESH_UNAVAILABLE' });
		}
	});

	// Sign a person out of every device. Admins only.
	router.post('/revoke-sessions', async (req, res) => {
		const caller = req.accountability;
		if (!caller?.user) return res.status(401).json({ error: 'Not signed in', code: 'NOT_SIGNED_IN' });
		if (caller.admin !== true) return res.status(403).json({ error: 'Admins only', code: 'ADMIN_ONLY' });

		const userId = req.body?.user_id;
		if (typeof userId !== 'string' || !UUID.test(userId)) {
			return res.status(400).json({ error: 'user_id is required', code: 'INVALID_USER_ID' });
		}

		try {
			await ensureCutoffTable();
			const user = await database('directus_users')
				.select('id', 'email', 'provider', 'external_identifier')
				.where({ id: userId })
				.first();
			if (!user) return res.status(404).json({ error: 'User not found', code: 'USER_NOT_FOUND' });

			// First, so that nothing below can leave the tokens renewable.
			// Keep revoked_at monotonic in case another instance's clock is slightly ahead.
			const existingCutoff = await database(CUTOFF_TABLE).select('revoked_at').where({ user_id: user.id }).first();
			const revokedAt = Math.max(nowSeconds(), existingCutoff ? Number(existingCutoff.revoked_at) : 0);
			await database(CUTOFF_TABLE)
				.insert({ user_id: user.id, revoked_at: revokedAt, revoked_by: caller.user })
				.onConflict('user_id')
				.merge();

			// Core's own sessions (Directus studio): these end at once.
			const sessionsCleared = await database('directus_sessions').where({ user: user.id }).delete();

			// Without this, a browser on the lost phone signs in again with no password asked.
			let keycloak = false;
			try {
				keycloak = await endKeycloakSessions(user);
			} catch (error) {
				logger.error(`[SSO] Keycloak logout failed while revoking sessions: ${error.message}`);
			}

			logger.info(`[SSO] Sessions of ${user.id} revoked by ${caller.user} (core: ${sessionsCleared}, keycloak: ${keycloak})`);
			res.setHeader('Cache-Control', 'no-store');
			return res.json({
				data: {
					user_id: user.id,
					revoked_at: new Date(revokedAt * 1000).toISOString(),
					sessions_cleared: sessionsCleared,
					keycloak_logged_out: keycloak,
				},
			});
		} catch (error) {
			logger.error(`[SSO] Revoking sessions failed: ${error.message}`);
			return res.status(500).json({ error: 'Could not revoke the sessions', code: 'REVOKE_FAILED' });
		}
	});
}

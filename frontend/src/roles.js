const RANK = { viewer: 1, analyst: 2, admin: 3 };

// UI convenience only: the backend enforces roles on every request.
export const hasRole = (session, minimum) => Boolean(session) && (RANK[session.role] || 0) >= RANK[minimum];

-- SQLite database: all generated UQ TON addresses, BIP39 entropy for exact recovery.
-- Query any ending (full scan):
-- SELECT address FROM wallets WHERE address LIKE '%GITA' LIMIT 100;
-- Fast exact 6-char suffix (index):
-- SELECT address FROM wallets WHERE suffix6='TUGITA' LIMIT 100;
-- Fast suffix of 3 chars (index):
-- SELECT address FROM wallets WHERE suffix3='ITA' LIMIT 100;
-- Count occurrences:
-- SELECT substr(address,-4) AS ending, count(*) AS n FROM wallets GROUP BY ending ORDER BY n DESC LIMIT 30;
CREATE TABLE IF NOT EXISTS wallets (
 id INTEGER PRIMARY KEY,
 address TEXT NOT NULL UNIQUE,
 suffix6 TEXT NOT NULL,
 suffix3 TEXT NOT NULL,
 entropy BLOB NOT NULL CHECK(length(entropy)=16),
 created_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_wallets_suffix6 ON wallets(suffix6);
CREATE INDEX IF NOT EXISTS idx_wallets_suffix3 ON wallets(suffix3);

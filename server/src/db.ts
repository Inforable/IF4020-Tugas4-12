import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface AccountRow {
  user_id: string;
  profile_id: string | null;
  scale_bits: number;
  ckks_params_b64: string;
  public_key_b64: string;
  relin_key_b64: string;
  balance_ciphertext_b64: string;
  activated_at: string;
}

export function openDb(path: string): DatabaseSync {
  mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS accounts (
      user_id TEXT PRIMARY KEY,
      profile_id TEXT,
      scale_bits INTEGER NOT NULL,
      ckks_params_b64 TEXT NOT NULL,
      public_key_b64 TEXT NOT NULL,
      relin_key_b64 TEXT NOT NULL,
      balance_ciphertext_b64 TEXT NOT NULL,
      activated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS transactions (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      tx_id TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL REFERENCES accounts(user_id),
      metadata_ciphertext_b64 TEXT NOT NULL,
      bill_ciphertext_b64 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_transactions_user ON transactions(user_id, seq);
  `);
  return db;
}

export interface TransactionRow {
  tx_id: string;
  metadata_ciphertext_b64: string;
  bill_ciphertext_b64: string;
  created_at: string;
}

export interface NewTransaction extends TransactionRow {
  user_id: string;
}

export const getAccount = (db: DatabaseSync, userId: string) =>
  db.prepare('SELECT * FROM accounts WHERE user_id = ?').get(userId) as unknown as AccountRow | undefined;

export const updateBalance = (db: DatabaseSync, userId: string, balanceCiphertextB64: string) =>
  db.prepare('UPDATE accounts SET balance_ciphertext_b64 = ? WHERE user_id = ?').run(balanceCiphertextB64, userId);

export function recordTransaction(db: DatabaseSync, tx: NewTransaction, balanceCiphertextB64: string): void {
  db.exec('BEGIN IMMEDIATE');
  try {
    updateBalance(db, tx.user_id, balanceCiphertextB64);
    db.prepare(
      `INSERT INTO transactions (tx_id, user_id, metadata_ciphertext_b64, bill_ciphertext_b64, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(tx.tx_id, tx.user_id, tx.metadata_ciphertext_b64, tx.bill_ciphertext_b64, tx.created_at);
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

export const listTransactions = (db: DatabaseSync, userId: string) =>
  db
    .prepare(
      'SELECT tx_id, metadata_ciphertext_b64, bill_ciphertext_b64, created_at FROM transactions WHERE user_id = ? ORDER BY seq ASC',
    )
    .all(userId) as unknown as TransactionRow[];

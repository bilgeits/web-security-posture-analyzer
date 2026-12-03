import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

const KEYLEN = 64;
const SALT_LEN = 16;

/**
 * Şifre hashleme — harici bağımlılık yok, Node'un yerleşik scrypt'i.
 * Format: scrypt$<salt-hex>$<hash-hex>
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_LEN);
  const derived = (await scryptAsync(password, salt, KEYLEN)) as Buffer;
  return `scrypt$${salt.toString("hex")}$${derived.toString("hex")}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;

  const salt = Buffer.from(parts[1]!, "hex");
  const expected = Buffer.from(parts[2]!, "hex");
  const derived = (await scryptAsync(password, salt, KEYLEN)) as Buffer;

  // Uzunluk farklıysa timingSafeEqual patlar → önce kontrol et
  if (derived.length !== expected.length) return false;
  return timingSafeEqual(derived, expected);
}

/** Şifre politikası — minimum güvenlik. */
export function validatePassword(password: string): string | null {
  if (password.length < 8) return "Şifre en az 8 karakter olmalı";
  if (!/[a-z]/i.test(password)) return "Şifre en az bir harf içermeli";
  if (!/[0-9]/.test(password)) return "Şifre en az bir rakam içermeli";
  return null;
}

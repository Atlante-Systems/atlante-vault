export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  categoryId: string;
  createdAt: string;
  updatedAt: string;
}

export interface Category {
  id: string;
  name: string;
  color: string;
  icon: string;
}

export interface VaultMeta {
  createdAt: string;
  updatedAt: string;
  version: number;
}

export interface VaultData {
  categories: Category[];
  entries: VaultEntry[];
  meta: VaultMeta;
}

export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  path: string;
}

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

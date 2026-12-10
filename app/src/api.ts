import { invoke } from "@tauri-apps/api/core";
import type { VaultData, VaultStatus, PasswordOptions } from "./types";

export const api = {
  vaultStatus: () => invoke<VaultStatus>("vault_status"),
  createVault: (password: string) => invoke<VaultData>("create_vault", { password }),
  unlockVault: (password: string) => invoke<VaultData>("unlock_vault", { password }),
  getVault: () => invoke<VaultData>("get_vault"),
  saveVault: (data: VaultData) => invoke<void>("save_vault", { data }),
  lockVault: () => invoke<void>("lock_vault"),
  changeMasterPassword: (currentPassword: string, newPassword: string) =>
    invoke<void>("change_master_password", { currentPassword, newPassword }),
  generatePassword: (options: PasswordOptions) =>
    invoke<string>("generate_password", { options }),
};

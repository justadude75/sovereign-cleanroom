//! Pluggable Enterprise KMS / HSM Master KEK Custody Providers & Hardware ISA Telemetry.
//!
//! Master KEK Resolution Priority:
//! 1. `SMESH_MASTER_KEY_HEX`  — 256-bit KEK injected by K8s Secrets / Vault Agent / Cloud KMS init container
//! 2. `SMESH_KMS_EXEC_CMD`    — External KMS/HSM CLI plugin (`aws kms`, `az keyvault`, `gcloud kms`,
//!                              `vault transit`, or PKCS#11 HSM wrapper) using a JSON stdin/stdout
//!                              envelope protocol (`{"action":"wrap"|"unwrap","payload_hex":"..."}`)
//! 3. `SMESH_MASTER_KEY_FILE` — Dedicated HSM-mounted tmpfs key file (32 raw bytes or 64 hex chars)
//! 4. OS-native sealing       — Windows DPAPI (`CryptProtectData`, `.master.dpapi`) or `.master.key`

use anyhow::{Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub trait MasterKeyProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn load_or_create_kek(&self, dir: &Path, create_if_missing: bool) -> Result<[u8; 32]>;
}

fn atomic_write_kek(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// 1. Environment-injected 256-bit KEK (`SMESH_MASTER_KEY_HEX`).
pub struct EnvHexKmsProvider {
    pub hex_key: String,
}

impl MasterKeyProvider for EnvHexKmsProvider {
    fn provider_name(&self) -> &'static str {
        "env-hex-kms"
    }

    fn load_or_create_kek(&self, _dir: &Path, _create_if_missing: bool) -> Result<[u8; 32]> {
        let raw = hex::decode(self.hex_key.trim()).context("decode SMESH_MASTER_KEY_HEX")?;
        anyhow::ensure!(
            raw.len() == 32,
            "SMESH_MASTER_KEY_HEX must be 32 bytes (64 hex chars)"
        );
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        Ok(key)
    }
}

/// 2. External Enterprise KMS / HSM CLI Envelope Provider (`SMESH_KMS_EXEC_CMD`).
///
/// Invokes the configured binary with JSON on stdin:
///   `{"action":"wrap"|"unwrap","payload_hex":"<hex>"}`
/// and expects JSON on stdout:
///   `{"result_hex":"<hex>"}`
/// Wrapped KEK ciphertext is persisted at `<dir>/secrets/.master.kms`.
pub struct ExternalExecKmsProvider {
    pub command_line: String,
}

#[derive(Serialize)]
struct KmsExecReq {
    action: &'static str,
    payload_hex: String,
}

#[derive(Deserialize)]
struct KmsExecResp {
    result_hex: String,
}

impl ExternalExecKmsProvider {
    fn invoke(&self, action: &'static str, payload: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<&str> = self.command_line.split_whitespace().collect();
        anyhow::ensure!(!parts.is_empty(), "empty SMESH_KMS_EXEC_CMD");
        let mut child = Command::new(parts[0])
            .args(&parts[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawn KMS exec plugin `{}`", self.command_line))?;
        let req = serde_json::to_vec(&KmsExecReq {
            action,
            payload_hex: hex::encode(payload),
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&req)?;
        }
        let output = child.wait_with_output()?;
        anyhow::ensure!(
            output.status.success(),
            "KMS exec plugin `{}` failed: {}",
            self.command_line,
            String::from_utf8_lossy(&output.stderr)
        );
        let resp: KmsExecResp = serde_json::from_slice(&output.stdout)
            .context("parse JSON response from SMESH_KMS_EXEC_CMD")?;
        let bytes = hex::decode(resp.result_hex.trim()).context("decode KMS result_hex")?;
        Ok(bytes)
    }
}

impl MasterKeyProvider for ExternalExecKmsProvider {
    fn provider_name(&self) -> &'static str {
        "external-exec-kms-hsm"
    }

    fn load_or_create_kek(&self, dir: &Path, create_if_missing: bool) -> Result<[u8; 32]> {
        let kms_path = dir.join("secrets/.master.kms");
        if kms_path.exists() {
            let wrapped = fs::read(&kms_path)?;
            let plain = self.invoke("unwrap", &wrapped)?;
            anyhow::ensure!(plain.len() == 32, "KMS unwrap returned {} bytes != 32", plain.len());
            let mut key = [0u8; 32];
            key.copy_from_slice(&plain);
            return Ok(key);
        }
        anyhow::ensure!(
            create_if_missing,
            "KMS-wrapped key missing at {}",
            kms_path.display()
        );
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        let wrapped = self.invoke("wrap", &key)?;
        atomic_write_kek(&kms_path, &wrapped)?;
        Ok(key)
    }
}

/// 3. Dedicated File / HSM-Mounted Tmpfs Key Provider (`SMESH_MASTER_KEY_FILE` or `.master.key`).
pub struct KeyFileProvider {
    pub custom_path: Option<PathBuf>,
}

impl MasterKeyProvider for KeyFileProvider {
    fn provider_name(&self) -> &'static str {
        "keyfile-tmpfs"
    }

    fn load_or_create_kek(&self, dir: &Path, create_if_missing: bool) -> Result<[u8; 32]> {
        let key_path = self
            .custom_path
            .clone()
            .unwrap_or_else(|| dir.join("secrets/.master.key"));
        if key_path.exists() {
            let raw = fs::read(&key_path)?;
            if raw.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                return Ok(key);
            }
            let s = String::from_utf8(raw).context("master keyfile must be 32 raw bytes or 64 hex")?;
            let decoded = hex::decode(s.trim()).context("decode hex master keyfile")?;
            anyhow::ensure!(decoded.len() == 32, "corrupt master keyfile length");
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
        anyhow::ensure!(
            create_if_missing,
            "master keyfile missing at {}",
            key_path.display()
        );
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        atomic_write_kek(&key_path, hex::encode(key).as_bytes())?;
        Ok(key)
    }
}

/// 4. OS-Native Windows DPAPI Provider (`CryptProtectData` / `CryptUnprotectData`).
#[cfg(windows)]
pub struct WindowsDpapiProvider;

#[cfg(windows)]
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    anyhow::ensure!(ok != 0, "Windows DPAPI CryptProtectData failed");
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(windows)]
fn dpapi_unprotect(protected: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    anyhow::ensure!(ok != 0, "Windows DPAPI CryptUnprotectData failed");
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(windows)]
impl MasterKeyProvider for WindowsDpapiProvider {
    fn provider_name(&self) -> &'static str {
        "windows-dpapi"
    }

    fn load_or_create_kek(&self, dir: &Path, create_if_missing: bool) -> Result<[u8; 32]> {
        let dpapi_path = dir.join("secrets/.master.dpapi");
        if dpapi_path.exists() {
            let blob = fs::read(&dpapi_path)?;
            let plain = dpapi_unprotect(&blob)?;
            anyhow::ensure!(plain.len() == 32, "corrupt DPAPI master key length");
            let mut key = [0u8; 32];
            key.copy_from_slice(&plain);
            return Ok(key);
        }
        anyhow::ensure!(
            create_if_missing,
            "DPAPI master key missing at {} (run `sovereign-mesh init` or set SMESH_MASTER_KEY_HEX)",
            dpapi_path.display()
        );
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        let protected = dpapi_protect(&key)?;
        atomic_write_kek(&dpapi_path, &protected)?;
        Ok(key)
    }
}

pub fn active_kms_provider() -> Box<dyn MasterKeyProvider> {
    if let Ok(module_path) = std::env::var("SMESH_PKCS11_MODULE")
        && !module_path.trim().is_empty()
    {
        let slot_id = std::env::var("SMESH_PKCS11_SLOT")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let pin = std::env::var("SMESH_PKCS11_PIN").unwrap_or_default();
        let key_label = std::env::var("SMESH_PKCS11_KEY_LABEL")
            .unwrap_or_else(|_| "smesh-master-kek".into());
        return Box::new(crate::pkcs11_hsm::Pkcs11MasterKeyProvider {
            backend: crate::pkcs11_hsm::NativePkcs11Module {
                module_path: PathBuf::from(module_path),
                slot_id,
                pin,
            },
            key_label,
        });
    }
    if let Ok(hex_key) = std::env::var("SMESH_MASTER_KEY_HEX")
        && !hex_key.trim().is_empty()
    {
        return Box::new(EnvHexKmsProvider { hex_key });
    }
    if let Ok(cmd) = std::env::var("SMESH_KMS_EXEC_CMD")
        && !cmd.trim().is_empty()
    {
        return Box::new(ExternalExecKmsProvider { command_line: cmd });
    }
    if let Ok(f) = std::env::var("SMESH_MASTER_KEY_FILE")
        && !f.trim().is_empty()
    {
        return Box::new(KeyFileProvider {
            custom_path: Some(PathBuf::from(f)),
        });
    }
    #[cfg(windows)]
    {
        Box::new(WindowsDpapiProvider)
    }
    #[cfg(not(windows))]
    {
        Box::new(KeyFileProvider { custom_path: None })
    }
}

pub fn load_or_create_master_key(dir: &Path, create_if_missing: bool) -> Result<[u8; 32]> {
    active_kms_provider().load_or_create_kek(dir, create_if_missing)
}

/// Active CPU SIMD acceleration profile detected at runtime (used for `/metrics` & `/healthz`).
pub fn detected_simd_isa() -> &'static str {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx512f") {
            return "AVX-512";
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            return "AVX2";
        }
        if std::arch::is_x86_feature_detected!("sse4.2") {
            return "SSE4.2";
        }
        "x86-Scalar"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "ARM-NEON"
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "Scalar"
    }
}

pub fn active_rayon_threads() -> usize {
    rayon::current_num_threads()
}

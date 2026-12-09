//! Pluggable key-value persistence for session state.
//!
//! The client crate provides an encrypted SQLite implementation; tests use
//! [`MemoryBackend`].

use std::collections::BTreeMap;

/// Errors are plain strings: the session layer only needs to report them.
pub trait Backend: Send {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String>;
    fn put(&mut self, ns: &str, key: &[u8], value: &[u8]) -> Result<(), String>;
    fn delete(&mut self, ns: &str, key: &[u8]) -> Result<(), String>;
    fn keys(&self, ns: &str) -> Result<Vec<Vec<u8>>, String>;
}

#[derive(Default)]
pub struct MemoryBackend {
    map: BTreeMap<(String, Vec<u8>), Vec<u8>>,
}

impl Backend for MemoryBackend {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        Ok(self.map.get(&(ns.to_string(), key.to_vec())).cloned())
    }
    fn put(&mut self, ns: &str, key: &[u8], value: &[u8]) -> Result<(), String> {
        self.map.insert((ns.to_string(), key.to_vec()), value.to_vec());
        Ok(())
    }
    fn delete(&mut self, ns: &str, key: &[u8]) -> Result<(), String> {
        self.map.remove(&(ns.to_string(), key.to_vec()));
        Ok(())
    }
    fn keys(&self, ns: &str) -> Result<Vec<Vec<u8>>, String> {
        Ok(self.map.keys().filter(|(n, _)| n == ns).map(|(_, k)| k.clone()).collect())
    }
}

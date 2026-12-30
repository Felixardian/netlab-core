// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    pub fn load_mode(&self) -> Option<String> {
        let key = self.namespace_key().unwrap_or_else(|| b"default".to_vec());
        self.with_db(|db| db.get_path(&[BUCKET_MODE], &key))?
            .map(|value| String::from_utf8_lossy(&value).into_owned())
            .filter(|mode| !mode.is_empty())
    }

    pub fn store_mode(&self, mode: &str) {
        let key = self.namespace_key().unwrap_or_else(|| b"default".to_vec());
        let mode = mode.to_string();
        self.mutate(|tx| tx.put_path(&[BUCKET_MODE], &key, mode.as_bytes()));
    }

    pub fn load_selected(&self) -> HashMap<String, String> {
        let path = self.bucket_path(BUCKET_SELECTED);
        let refs = Self::path_refs(&path);
        self.with_db(|db| {
            let mut selected = HashMap::new();
            db.for_each_path(&refs, &mut |key, is_bucket, value| {
                if !is_bucket && !value.is_empty() {
                    selected.insert(
                        String::from_utf8_lossy(key).into_owned(),
                        String::from_utf8_lossy(value).into_owned(),
                    );
                }
                true
            })?;
            Ok(selected)
        })
        .unwrap_or_default()
    }

    pub fn store_selected(&self, group: &str, member: &str) {
        let path = self.bucket_path(BUCKET_SELECTED);
        let (group, member) = (group.to_string(), member.to_string());
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            tx.put_path(&refs, group.as_bytes(), member.as_bytes())
        });
    }

    /// cache.go LoadGroupExpand: (isExpand, loaded).
    pub fn load_group_expand(&self, group: &str) -> (bool, bool) {
        let path = self.bucket_path(BUCKET_EXPAND);
        let refs = Self::path_refs(&path);
        match self
            .with_db(|db| db.get_path(&refs, group.as_bytes()))
            .flatten()
        {
            Some(value) if value.len() == 1 => (value[0] == 1, true),
            _ => (false, false),
        }
    }

    pub fn store_group_expand(&self, group: &str, expand: bool) {
        let path = self.bucket_path(BUCKET_EXPAND);
        let group = group.to_string();
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            tx.put_path(&refs, group.as_bytes(), &[u8::from(expand)])
        });
    }

    pub(crate) fn load_branch_binary(
        &self,
        kind: &[u8],
        tag: &str,
        legacy: bool,
    ) -> Option<SavedBinary> {
        let mut branch_path = self.bucket_path(BUCKET_BRANCH);
        branch_path.push(kind.to_vec());
        let branch_refs = Self::path_refs(&branch_path);
        if let Some(data) = self
            .with_db(|db| db.get_path(&branch_refs, tag.as_bytes()))
            .flatten()
        {
            // A corrupt new record must not resurrect an
            // old record (saved_binary.go).
            return unmarshal_branch_binary(&data);
        }
        if !legacy {
            return None;
        }
        let legacy_path = self.bucket_path(kind);
        let legacy_refs = Self::path_refs(&legacy_path);
        let data = self
            .with_db(|db| db.get_path(&legacy_refs, tag.as_bytes()))
            .flatten()?;
        if data.is_empty() || (data[0] != 1 && data[0] != 2) {
            return None;
        }
        let mut value = SavedBinary::unmarshal(&data)?;
        if !value.content.is_empty() {
            value.hash = md5_hash(&value.content);
        }
        Some(value)
    }

    pub(crate) fn save_branch_binary(&self, kind: &[u8], tag: &str, value: &SavedBinary) {
        // Boundedness batch 3: never persist an oversize
        // record (it would be rejected on load anyway;
        // keeping the previous record is strictly better).
        if !value.within_caps() {
            return;
        }
        let data = marshal_branch_binary(value);
        let mut path = self.bucket_path(BUCKET_BRANCH);
        path.push(kind.to_vec());
        let tag = tag.to_string();
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            tx.put_path(&refs, tag.as_bytes(), &data)
        });
    }

    pub fn load_rule_set(&self, tag: &str) -> Option<SavedBinary> {
        self.load_branch_binary(BUCKET_RULE_SET, tag, true)
    }

    pub fn save_rule_set(&self, tag: &str, value: &SavedBinary) {
        self.save_branch_binary(BUCKET_RULE_SET, tag, value);
    }

    /// 304 revalidation touch: patch last-updated + URL
    /// hash in the stored record without unmarshaling or
    /// re-marshaling its content. The KV layer still
    /// copies the raw value in/out (bbolt value
    /// semantics); no content copy happens above it.
    /// Legacy (pre-branch) records fall back to
    /// load+save, migrating them to the branch format.
    pub fn touch_rule_set(&self, tag: &str, last_updated_unix: i64, url_hash: &[u8]) -> bool {
        let mut branch_path = self.bucket_path(BUCKET_BRANCH);
        branch_path.push(BUCKET_RULE_SET.to_vec());
        let branch_refs = Self::path_refs(&branch_path);
        if let Some(mut data) = self
            .with_db(|db| db.get_path(&branch_refs, tag.as_bytes()))
            .flatten()
        {
            if !patch_branch_binary_metadata(&mut data, last_updated_unix, url_hash) {
                return false;
            }
            let tag = tag.to_string();
            self.mutate(|tx| {
                let refs = Self::path_refs(&branch_path);
                tx.put_path(&refs, tag.as_bytes(), &data)
            });
            return true;
        }
        match self.load_rule_set(tag) {
            Some(mut saved) => {
                saved.last_updated_unix = last_updated_unix;
                saved.url_hash = url_hash.to_vec();
                self.save_rule_set(tag, &saved);
                true
            }
            None => false,
        }
    }

    pub fn load_subscription(&self, tag: &str) -> Option<SavedBinary> {
        self.load_branch_binary(BUCKET_OUTBOUND_PROVIDER, tag, false)
    }

    pub fn save_subscription(&self, tag: &str, value: &SavedBinary) {
        self.save_branch_binary(BUCKET_OUTBOUND_PROVIDER, tag, value);
    }

    /// Pending promotion may clear the candidate only after the DB commit.
    pub fn save_subscription_checked(
        &self,
        tag: &str,
        value: &SavedBinary,
    ) -> Result<(), CoreError> {
        if !value.within_caps() {
            return Err(msg("provider cache record exceeds limit"));
        }
        let data = marshal_branch_binary(value);
        let mut path = self.bucket_path(BUCKET_BRANCH);
        path.push(BUCKET_OUTBOUND_PROVIDER.to_vec());
        self.transact(|tx, _| tx.put_path(&Self::path_refs(&path), tag.as_bytes(), &data))?
            .ok_or_else(|| msg("provider cache reset before commit"))
    }

    pub fn load_external_ui(&self, tag: &str) -> Option<SavedBinary> {
        let path = self.bucket_path(BUCKET_EXTERNAL_UI);
        let refs = Self::path_refs(&path);
        let data = self
            .with_db(|db| db.get_path(&refs, tag.as_bytes()))
            .flatten()?;
        if data.is_empty() {
            return None;
        }
        SavedBinary::unmarshal(&data)
    }

    pub fn save_external_ui(&self, tag: &str, value: &SavedBinary) {
        if !value.within_caps() {
            return;
        }
        let data = value.marshal();
        let path = self.bucket_path(BUCKET_EXTERNAL_UI);
        let tag = tag.to_string();
        self.mutate(|tx| {
            let refs = Self::path_refs(&path);
            tx.put_path(&refs, tag.as_bytes(), &data)
        });
    }
}

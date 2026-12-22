// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    pub fn load_mode(&self) -> Option<String> {
        self.read(|cache, root| {
            let bucket = root.bucket(BUCKET_MODE)?;
            let key = cache.namespace_key().unwrap_or_else(|| b"default".to_vec());
            bucket
                .get(&key)
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .filter(|mode| !mode.is_empty())
        })
    }

    pub fn store_mode(&self, mode: &str) {
        let mode = mode.to_string();
        self.mutate(|cache, root| {
            let key = cache.namespace_key().unwrap_or_else(|| b"default".to_vec());
            root.bucket_mut(BUCKET_MODE).put(key, mode.into_bytes());
        });
    }

    pub fn load_selected(&self) -> HashMap<String, String> {
        self.read(|cache, root| {
            cache
                .bucket(root, BUCKET_SELECTED)
                .map(|bucket| {
                    bucket
                        .entries
                        .iter()
                        .filter_map(|(k, v)| match v {
                            crate::bbolt::Entry::Value(value) if !value.is_empty() => Some((
                                String::from_utf8_lossy(k).into_owned(),
                                String::from_utf8_lossy(value).into_owned(),
                            )),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
    }

    pub fn store_selected(&self, group: &str, member: &str) {
        let (group, member) = (group.to_string(), member.to_string());
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_SELECTED)
                .put(group.into_bytes(), member.into_bytes());
        });
    }

    /// cache.go LoadGroupExpand: (isExpand, loaded).
    pub fn load_group_expand(&self, group: &str) -> (bool, bool) {
        self.read(|cache, root| {
            match cache
                .bucket(root, BUCKET_EXPAND)
                .and_then(|bucket| bucket.get(group.as_bytes()))
            {
                Some([value]) => (*value == 1, true),
                _ => (false, false),
            }
        })
    }

    pub fn store_group_expand(&self, group: &str, expand: bool) {
        let group = group.to_string();
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_EXPAND)
                .put(group.into_bytes(), vec![u8::from(expand)]);
        });
    }

    pub(crate) fn load_branch_binary(
        &self,
        kind: &[u8],
        tag: &str,
        legacy: bool,
    ) -> Option<SavedBinary> {
        self.read(|cache, root| {
            if let Some(data) = cache
                .bucket(root, BUCKET_BRANCH)
                .and_then(|namespace| namespace.bucket(kind))
                .and_then(|bucket| bucket.get(tag.as_bytes()))
            {
                // A corrupt new record must not resurrect an
                // old record (saved_binary.go).
                return unmarshal_branch_binary(data);
            }
            if !legacy {
                return None;
            }
            let data = cache.bucket(root, kind)?.get(tag.as_bytes())?;
            if data.is_empty() || (data[0] != 1 && data[0] != 2) {
                return None;
            }
            let mut value = SavedBinary::unmarshal(data)?;
            if !value.content.is_empty() {
                value.hash = md5_hash(&value.content);
            }
            Some(value)
        })
    }

    pub(crate) fn save_branch_binary(&self, kind: &[u8], tag: &str, value: &SavedBinary) {
        let data = marshal_branch_binary(value);
        let tag = tag.to_string();
        let kind = kind.to_vec();
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_BRANCH)
                .bucket_mut(&kind)
                .put(tag.into_bytes(), data);
        });
    }

    pub fn load_rule_set(&self, tag: &str) -> Option<SavedBinary> {
        self.load_branch_binary(BUCKET_RULE_SET, tag, true)
    }

    pub fn save_rule_set(&self, tag: &str, value: &SavedBinary) {
        self.save_branch_binary(BUCKET_RULE_SET, tag, value);
    }

    pub fn load_subscription(&self, tag: &str) -> Option<SavedBinary> {
        self.load_branch_binary(BUCKET_OUTBOUND_PROVIDER, tag, false)
    }

    pub fn save_subscription(&self, tag: &str, value: &SavedBinary) {
        self.save_branch_binary(BUCKET_OUTBOUND_PROVIDER, tag, value);
    }

    pub fn load_external_ui(&self, tag: &str) -> Option<SavedBinary> {
        self.read(|cache, root| {
            let data = cache
                .bucket(root, BUCKET_EXTERNAL_UI)?
                .get(tag.as_bytes())?;
            if data.is_empty() {
                return None;
            }
            SavedBinary::unmarshal(data)
        })
    }

    pub fn save_external_ui(&self, tag: &str, value: &SavedBinary) {
        let data = value.marshal();
        let tag = tag.to_string();
        self.mutate(|cache, root| {
            cache
                .create_bucket(root, BUCKET_EXTERNAL_UI)
                .put(tag.into_bytes(), data);
        });
    }
}

// Copyright 2020-2021 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright 2023 Nitrokey
// SPDX-License-Identifier: Apache-2.0
// modified from https://github.com/aws/aws-nitro-enclaves-acm

pub mod attr;
pub mod object;
use log::info;
use std::{collections::HashMap, time::SystemTime};

use super::key::NetHSMId;
use crate::ck::CkObjectHandle;

pub use object::Object;

#[derive(Debug)]
pub struct Db {
    objects: HashMap<CkObjectHandle, Object>,
    next_handle: CkObjectHandle,
    last_fetchall_timestamp: Option<SystemTime>,
    is_being_fetched: bool,
}

impl Db {
    pub fn new() -> Self {
        Self {
            objects: HashMap::new(),
            next_handle: CkObjectHandle::FIRST,
            last_fetchall_timestamp: None,
            is_being_fetched: false,
        }
    }

    pub fn fetched_all_keys(&self) -> bool {
        self.last_fetchall_timestamp
            .map(|last| {
                last.elapsed()
                    // cache for 1 hour
                    .map(|elapsed| elapsed.as_secs() < 3600)
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    pub fn is_being_fetched(&self) -> bool {
        self.is_being_fetched
    }

    pub fn set_is_being_fetched(&mut self, value: bool) {
        self.is_being_fetched = value;
    }

    pub fn set_fetched_all_keys(&mut self, fetched_all_keys: bool) {
        if fetched_all_keys {
            self.last_fetchall_timestamp = Some(SystemTime::now());
            self.is_being_fetched = false;
        } else {
            self.last_fetchall_timestamp = None;
        }
    }

    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.set_fetched_all_keys(false);
        self.objects.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = (CkObjectHandle, &Object)> {
        self.objects
            .iter()
            .map(|(handle, object)| (*handle, object))
    }

    pub fn add_objects<I>(&mut self, objects: I) -> Vec<(CkObjectHandle, Object)>
    where
        I: IntoIterator<Item = Object>,
    {
        objects.into_iter().map(|o| self.add_object(o)).collect()
    }

    pub fn add_object(&mut self, object: Object) -> (CkObjectHandle, Object) {
        // check if the object already exists

        let found = self
            .objects
            .iter_mut()
            .find(|(_, obj)| obj.id == object.id && obj.kind() == object.kind());

        if let Some((handle, obj)) = found {
            *obj = object;
            return (*handle, obj.clone());
        }

        // increment the handle

        let handle = self.next_handle;
        self.next_handle = handle.next();

        self.objects.insert(handle, object);

        (handle, self.objects.get(&handle).unwrap().clone())
    }

    pub fn object(&self, handle: CkObjectHandle) -> Option<&Object> {
        self.objects.get(&handle)
    }

    pub fn remove(&mut self, handle: CkObjectHandle) -> Option<Object> {
        self.objects.remove(&handle)
    }

    pub fn update(
        &mut self,
        old_id: &NetHSMId,
        new_id: Option<&NetHSMId>,
        new_label: Option<&str>,
    ) {
        for object in self.objects.values_mut() {
            if &object.id == old_id {
                info!(
                    "Updating object {:?}:{} with id = {new_id:?}, label = {new_label:?}",
                    object.kind(),
                    object.id,
                );
                object.update(new_id.cloned(), new_label.map(|s| s.to_owned()));
            }
        }
    }

    pub fn remove_objects_by_id(&mut self, id: &NetHSMId) {
        self.objects.retain(|_, object| &object.id != id)
    }
}

#[cfg(test)]
mod tests {
    use nethsm_sdk_rs::models::{KeyMechanism, KeyPublicData, KeyRestrictions, KeyType, PublicKey};

    use super::*;
    use crate::backend::key::NetHSMId;

    const EC_KEY_DATA: &str =
        "BEOd6komOh7iaKJGoOJlmnEGyXPru2D4c46K1I11VKPnoUjTaneez4Xhb+fJWQKzQalkqNBmhehZK3AwH6hecvg=";

    fn ec_key(label: &str) -> PublicKey {
        let mut public_key = PublicKey::new(
            vec![KeyMechanism::EcdsaSignature],
            KeyType::EcP256,
            KeyRestrictions::new(),
            0,
        );
        let mut public_data = KeyPublicData::new();
        public_data.data = Some(EC_KEY_DATA.to_owned());
        public_key.public = Some(Box::new(public_data));
        public_key.label = Some(label.to_owned());
        public_key
    }

    #[test]
    fn test_adding_same_object() {
        let id = NetHSMId::try_from("id".to_owned()).unwrap();
        let key_data = ec_key("id");
        let mut db = Db::new();
        let objects = object::from_key_data(key_data, id).unwrap();
        let object = objects.first().unwrap();

        let (handle1, object1) = db.add_object(object.clone());
        let (handle2, object2) = db.add_object(object.clone());
        assert_eq!(handle1, handle2);
        assert_eq!(object1.id, object2.id);
    }
}

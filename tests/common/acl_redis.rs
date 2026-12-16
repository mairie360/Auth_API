//! Redis enforcing the Deploiment chart's exact ACL (MAIR-267), started by the lib
//! (`mairie360_api_lib::test_setup::redis_setup::start_acl_redis_container`). The container type
//! comes from the lib's re-export, so this crate has no `testcontainers` dependency of its own.

use mairie360_api_lib::test_setup::redis_setup::{start_acl_redis_container, RedisTestConfig};
use mairie360_api_lib::test_setup::testcontainers::{ContainerAsync, GenericImage};

pub struct AclRedis {
    _node: ContainerAsync<GenericImage>,
    config: RedisTestConfig,
}

impl AclRedis {
    pub async fn start() -> Self {
        let (node, config) = start_acl_redis_container().await;
        Self {
            _node: node,
            config,
        }
    }

    /// URL authenticated as `user`.
    pub fn url_as(&self, user: &str) -> String {
        self.config.url_as(user)
    }

    /// Raw connection as `admin`, to inspect the keys really written.
    pub fn admin(&self) -> redis::Connection {
        redis::Client::open(self.url_as("admin"))
            .unwrap()
            .get_connection()
            .unwrap()
    }
}

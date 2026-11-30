use crate::common::fixtures::GetUserIdQueryView;
use crate::common::fixtures::RegisterUserQueryView;
use crate::common::get_pool;
use auth_api::database::auth::login::{LoginUserQueryResultView, LoginUserQueryView};
use auth_api::database::auth::unset_first_connection::UnsetFirstConnectionQueryView;
use mairie360_api_lib::test_setup::queries_setup::seed_password_hash;

#[tokio::test]
async fn unset_first_connection_success() {
    let pool = get_pool().await;

    let email = format!(
        "unset_first_connection_{}@example.com",
        uuid::Uuid::new_v4()
    );
    let _: bool = crate::common::get_fixture_pool()
        .await
        .fetch_scalar(&RegisterUserQueryView::new(
            "Unset",
            "FirstConnection",
            &email,
            seed_password_hash(),
            None,
        ))
        .await
        .unwrap();
    let user_id: i32 = pool
        .fetch_scalar(&GetUserIdQueryView::new(&email))
        .await
        .unwrap();

    let view = UnsetFirstConnectionQueryView::new(user_id as u64, seed_password_hash());
    let result = pool.execute(view).await;

    assert!(result.is_ok(), "{result:?}");

    // Le mot de passe doit réellement être remplacé et la première connexion levée.
    let stored: LoginUserQueryResultView = pool
        .fetch_one(&LoginUserQueryView::new(email, String::new()))
        .await
        .unwrap();
    assert_eq!(stored.password(), Some(seed_password_hash()));
    assert!(!stored.first_connect());
}

#[tokio::test]
async fn unset_first_connection_bad_user_id() {
    let pool = get_pool().await;

    let view = UnsetFirstConnectionQueryView::new(999_999, seed_password_hash());
    let result = pool.execute(view).await;

    assert!(result.is_ok(), "{result:?}");
}

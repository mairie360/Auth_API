use crate::common::get_pool;
use auth_api::database::auth::login::{LoginUserQueryResultView, LoginUserQueryView};
use mairie360_api_lib::database::error::DbError;
use mairie360_api_lib::error::ApiLibError;
use mairie360_api_lib::test_setup::queries_setup::seed_password_hash;

#[tokio::test]
async fn test_login_user_success() {
    let pool = get_pool().await;
    let result: LoginUserQueryResultView = pool
        .fetch_one(&LoginUserQueryView::new(
            "alice@example.com".to_string(),
            "password123".to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(
        result,
        LoginUserQueryResultView::new(1, Some(seed_password_hash().to_string()), true)
    );
}

#[tokio::test]
async fn test_login_user_wrong_password() {
    let pool = get_pool().await;

    let result: Result<LoginUserQueryResultView, _> = pool
        .fetch_one(&LoginUserQueryView::new(
            "alice@example.com".to_string(),
            "wrong_pass".to_string(),
        ))
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_login_user_unknown_email() {
    let pool = get_pool().await;

    let result: Result<LoginUserQueryResultView, _> = pool
        .fetch_one(&LoginUserQueryView::new(
            "stranger@danger.com".to_string(),
            "any_password".to_string(),
        ))
        .await;

    assert!(matches!(
        result,
        Err(ApiLibError::Database(DbError::NotFound))
    ));
}

use crate::common::fixtures::GetUserIdQueryView;
use crate::common::fixtures::RegisterUserQueryView;
use crate::common::get_pool;
use auth_api::database::auth::change_password::ChangePasswordQueryView;
use auth_api::database::auth::login::{LoginUserQueryResultView, LoginUserQueryView};
use mairie360_api_lib::test_setup::queries_setup::seed_password_hash;

#[tokio::test]
async fn change_password_success() {
    let pool = get_pool().await;

    let email = format!("change_password_{}@example.com", uuid::Uuid::new_v4());
    let _: bool = crate::common::get_fixture_pool()
        .await
        .fetch_scalar(&RegisterUserQueryView::new(
            "Change",
            "Password",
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

    let view = ChangePasswordQueryView::new(seed_password_hash(), user_id as u64);
    let result = pool.execute(view).await;

    assert!(result.is_ok(), "{result:?}");

    let login_result: LoginUserQueryResultView = pool
        .fetch_one(&LoginUserQueryView::new(
            email,
            seed_password_hash().to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(
        login_result.password().map(str::trim),
        Some(seed_password_hash())
    );
}

#[tokio::test]
async fn change_password_bad_user_id() {
    let pool = get_pool().await;

    let view = ChangePasswordQueryView::new(seed_password_hash(), 999_999);
    let result = pool.execute(view).await;

    assert!(result.is_ok(), "{result:?}");
}

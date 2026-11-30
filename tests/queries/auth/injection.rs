use crate::common::fixtures::RegisterUserQueryView;
use crate::common::{get_pool, get_pool_for, get_raw_pool};
use auth_api::database::auth::login::{LoginUserQueryResultView, LoginUserQueryView};
use mairie360_api_lib::database::error::DbError;
use mairie360_api_lib::database::query_views::DoesUserExistByIdQueryView;
use mairie360_api_lib::error::ApiLibError;
use mairie360_api_lib::test_setup::isolated::isolated_db;
use mairie360_api_lib::test_setup::queries_setup::seed_password_hash;
use sqlx::PgPool;

async fn sync_user_sequence(pool: &PgPool) -> Result<(), sqlx::Error> {
    // Cette requête récupère le nom de la séquence associée à la colonne 'id'
    // de la table 'users' et la met à jour avec le MAX(id) actuel.
    let sync_query = r"
        SELECT setval(
            pg_get_serial_sequence('users', 'id'),
            COALESCE(MAX(id), 1),
            max(id) IS NOT NULL
        ) FROM users;
    ";

    sqlx::query(sync_query).execute(pool).await?;

    Ok(())
}

#[tokio::test]
async fn test_injection_login_email() {
    let pool = get_pool().await;

    let malicious_email = "' OR 1=1 --";

    let result: Result<LoginUserQueryResultView, _> = pool
        .fetch_one(&LoginUserQueryView::new(
            malicious_email.to_string(),
            "any_password".to_string(),
        ))
        .await;

    assert!(matches!(
        result,
        Err(ApiLibError::Database(DbError::NotFound))
    ));
}

#[tokio::test]
async fn test_injection_register_fields() {
    // Its own database (MAIR-1002): resetting the sequence of `users` would make the concurrent
    // inserts of the other tests collide.
    let db = isolated_db().await;
    let pool = get_pool_for(&db).await;
    let raw_pool = get_raw_pool(db.url()).await;
    sync_user_sequence(&raw_pool).await.unwrap();

    let malicious_name = "John'); DROP TABLE users; --";

    let unique_email = format!("test_{}@test.com", uuid::Uuid::new_v4());

    let result: bool = crate::common::get_fixture_pool_for(&db)
        .await
        .fetch_scalar(&RegisterUserQueryView::new(
            malicious_name,
            "Doe",
            &unique_email,
            seed_password_hash(),
            None,
        ))
        .await
        .unwrap();

    assert!(result);

    let check_result: bool = pool
        .fetch_scalar(&DoesUserExistByIdQueryView::new(1))
        .await
        .unwrap();

    assert!(check_result);
}

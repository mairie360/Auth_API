use auth_api::endpoints::swagger::ApiDoc;
use utoipa::OpenApi;

fn main() {
    // 1. Obtenir la structure OpenApi
    let doc = ApiDoc::openapi();

    // 2. Utiliser serde_yaml ou la méthode intégrée si la feature "yaml" est activée
    // Si vous avez la feature "yaml" dans Cargo.toml :
    match doc.to_json() {
        Ok(json) => println!("{json}"),
        Err(err) => eprintln!("Failed to generate the OpenAPI JSON: {err}"),
    }
}

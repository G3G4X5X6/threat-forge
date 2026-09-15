use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "web/dist"]
pub struct UiAssets;

pub async fn static_handler(uri: axum::http::Uri) -> axum::response::Response {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;

    let path = uri.path().trim_start_matches('/');
    let file = if path.is_empty() {
        UiAssets::get("index.html")
    } else {
        UiAssets::get(path).or_else(|| UiAssets::get("index.html"))
    };
    match file {
        Some(content) => {
            let mime = if path.is_empty() || UiAssets::get(path).is_none() {
                "text/html; charset=utf-8".to_string()
            } else {
                mime_guess::from_path(path)
                    .first_or_octet_stream()
                    .to_string()
            };
            ([(header::CONTENT_TYPE, mime)], content.data).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

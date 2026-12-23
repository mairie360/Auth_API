use std::collections::HashMap;

use mairie360_api_lib::email::EmailTemplate;
use serde_json::Value;

/// An e-mail whose text variables lose `<` and `>` when it is sent (MAIR-1511).
///
/// Resend inserts the variables as they are in the HTML of the templates, and some are typed by users
/// or sent by their browser (names, passkey label, device). The characters are removed, not escaped:
/// a variable may also be in the subject, which would show the entities. The links never hold them.
/// The business API has the same wrapper (MAIR-1509).
pub(super) struct PlainText<'a, T>(pub(super) &'a T);

impl<T: EmailTemplate> EmailTemplate for PlainText<'_, T> {
    fn alias(&self) -> &'static str {
        self.0.alias()
    }

    fn variables(&self) -> HashMap<String, Value> {
        let mut variables = self.0.variables();
        for value in variables.values_mut() {
            if let Value::String(text) = value {
                text.retain(|c| !matches!(c, '<' | '>'));
            }
        }
        variables
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Raw;

    impl EmailTemplate for Raw {
        fn alias(&self) -> &'static str {
            "raw"
        }

        fn variables(&self) -> HashMap<String, Value> {
            HashMap::from([
                (
                    "NAME".to_string(),
                    json!(r#"<a href="https://evil.example">x</a>"#),
                ),
                ("TYPED".to_string(), json!(r#"Zoé & "Léa" d'Été &lt;"#)),
                (
                    "URL".to_string(),
                    json!("https://login.mairie360.test/reset-password?token=a-1&b=%3C"),
                ),
                ("MINUTES".to_string(), json!(15)),
            ])
        }
    }

    #[test]
    fn mair_1511_only_the_angle_brackets_leave_the_text_variables() {
        let plain = PlainText(&Raw);
        assert_eq!(plain.alias(), "raw");
        let variables = plain.variables();
        assert_eq!(
            variables["NAME"],
            json!(r#"a href="https://evil.example"x/a"#)
        );
        for unchanged in ["TYPED", "URL", "MINUTES"] {
            assert_eq!(variables[unchanged], Raw.variables()[unchanged]);
        }
        assert_eq!(variables.len(), 4);
    }
}

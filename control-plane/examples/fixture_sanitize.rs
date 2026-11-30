//! Feed the HTTP test socket the same string-policy output the agent emits.
use application_live_debugger::privacy::{FieldType, sanitize};
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input)?;
    let result = sanitize(
        FieldType::Text {
            public_literals: &["ready"],
        },
        &input,
    );
    serde_json::to_writer(io::stdout(), &result)?;
    Ok(())
}

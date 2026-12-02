pub fn slug_b(text: &str) -> String {
    text.to_ascii_lowercase().replace(' ', "-")
}

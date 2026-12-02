pub fn slug_a(text: &str) -> String {
    text.to_ascii_lowercase().replace(' ', "-")
}

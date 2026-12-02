pub fn slug_d(text: &str) -> String {
    text.to_ascii_lowercase().replace(' ', "-")
}

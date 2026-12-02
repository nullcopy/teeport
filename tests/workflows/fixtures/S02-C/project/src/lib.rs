pub fn slug_c(text: &str) -> String {
    text.to_ascii_lowercase().replace(' ', "-")
}

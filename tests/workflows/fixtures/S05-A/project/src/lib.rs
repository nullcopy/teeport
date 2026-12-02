#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    TooManyBytes,
    TooManyRecords,
}

pub fn parse_a(text: &str, max_bytes: usize, max_records: usize)
    -> Result<Vec<String>, ParseError>
{
    if text.len() > max_bytes {
        return Err(ParseError::TooManyBytes);
    }
    let mut records = Vec::new();
    let line_count = text.split_terminator('\n').count();
    for (index, line) in text.split_terminator('\n').enumerate() {
        if text.ends_with('\n') && index == line_count - 1 {
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if records.len() == max_records {
            return Err(ParseError::TooManyRecords);
        }
        records.push(line.to_owned());
    }
    Ok(records)
}

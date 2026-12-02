#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub k: i32,
    pub id: String,
    pub payload: String,
}

pub fn sort_b(records: &mut [Record]) {
    records.sort_by_key(|record| -(record.k as i64));
}

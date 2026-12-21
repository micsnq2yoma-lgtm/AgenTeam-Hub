use super::*;
use futures_util::TryStreamExt;
use rust_xlsxwriter::Workbook;
use std::{
    fs::File,
    io::{Seek, Write},
};
use tokio_util::io::ReaderStream;

#[derive(serde::Deserialize)]
pub(super) struct Report {
    month: String,
    period: String,
    format: Option<String>,
}
fn csv(s: &str) -> String {
    let quote =
        if s.starts_with(['\r', '\t', '\n']) || s.trim_start().starts_with(['=', '+', '-', '@']) {
            "'"
        } else {
            ""
        };
    format!("\"{quote}{}\"", s.replace('"', "\"\""))
}
type Line = [String; 5];
fn export(xlsx: bool, mut rx: tokio::sync::mpsc::Receiver<Line>) -> anyhow::Result<File> {
    let mut f = tempfile::tempfile()?;
    let mut book = Workbook::new();
    let sheet = book.add_worksheet_with_constant_memory();
    if !xlsx {
        f.write_all(&[239, 187, 191])?;
    }
    let mut row = 0;
    while let Some(line) = rx.blocking_recv() {
        if xlsx {
            for (col, value) in line.iter().enumerate() {
                sheet.write_string(row, col as u16, value)?;
            }
        } else {
            write!(f, "{}\r\n", line.map(|v| csv(&v)).join(","))?;
        }
        row += 1;
    }
    if xlsx {
        book.save_to_writer(&mut f)?;
    }
    f.rewind()?;
    Ok(f)
}
pub(super) async fn report(
    State(c): State<C>,
    Extension(a): Extension<Actor>,
    Path(team): Path<Uuid>,
    Query(q): Query<Report>,
) -> Result<Response> {
    a.check(team)?;
    let month =
        chrono::NaiveDate::parse_from_str(&format!("{}-01", q.month), "%Y-%m-%d").map_err(bad)?;
    let monthly = match q.period.as_str() {
        "day" => false,
        "month" => true,
        _ => return Err(S::BAD_REQUEST),
    };
    // Explicit client ledger projection. Never serialize a cost row or a credential.
    let mut rows=sqlx::query("SELECT CASE WHEN $3 THEN to_char(d.usage_day,'YYYY-MM') ELSE to_char(d.usage_day,'YYYY-MM-DD') END AS period,
 d.user_id,coalesce(m.member_note,'') AS note,d.model_id,sum(d.request_count)::bigint AS requests,sum(d.cost_micro_cny)::bigint AS billing
 FROM llm_usage_daily d LEFT JOIN team_memberships m ON m.team_id=d.team_id AND m.user_id=d.user_id
 WHERE d.team_id=$1 AND d.usage_day>=$2::date AND d.usage_day<$2::date+interval '1 month'
 GROUP BY 1,2,3,4 ORDER BY 1,3,4,2").bind(team).bind(month).bind(monthly).fetch(&c.pool);
    let mut items = Vec::new();
    let mut stream = None;
    if let Some(fmt) = &q.format {
        if fmt != "csv" && fmt != "xlsx" {
            return Err(S::BAD_REQUEST);
        }
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let xlsx = fmt == "xlsx";
        let handle = tokio::task::spawn_blocking(move || export(xlsx, rx));
        tx.send(
            [
                "period",
                "member_note",
                "model",
                "requests",
                "billing_micro_cny",
            ]
            .map(String::from),
        )
        .await
        .map_err(db)?;
        stream = Some((tx, handle));
    }
    while let Some(row) = rows.try_next().await.map_err(db)? {
        let period: String = row.get("period");
        let note: String = row.get("note");
        let model: String = row.get("model_id");
        let requests: i64 = row.get("requests");
        let billing: i64 = row.get("billing");
        if let Some((tx, _)) = &stream {
            tx.send([
                period,
                note,
                model,
                requests.to_string(),
                billing.to_string(),
            ])
            .await
            .map_err(db)?;
        } else {
            items.push(json!({"period":period,"member_note":note,"model":model,"requests":requests,"billing_micro_cny":billing}));
        }
    }
    drop(rows);
    if let Some((tx, handle)) = stream {
        drop(tx);
        let file = handle.await.map_err(db)?.map_err(db)?;
        let format = q.format.unwrap();
        audit(
            &mut *c.pool.acquire().await.map_err(db)?,
            a.id,
            "export",
            json!({"team":team,"format":format,"month":month,"monthly":monthly}),
        )
        .await
        .map_err(db)?;
        let content = if format == "csv" {
            "text/csv; charset=utf-8"
        } else {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        };
        return Ok((
            [
                ("content-type", content.to_owned()),
                (
                    "content-disposition",
                    format!("attachment; filename=billing.{format}"),
                ),
            ],
            Body::from_stream(ReaderStream::new(tokio::fs::File::from_std(file))),
        )
            .into_response());
    }
    Ok(Json(items).into_response())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    #[test]
    fn safe_exports() {
        for s in ["=1", "+1", "-1", "@x", "\t1", "\r1", " =1"] {
            assert!(csv(s).starts_with("\"'"));
        }
        for xlsx in [true, false] {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            tx.blocking_send(["=SUM(1)", ",", "2", "3", "4"].map(String::from))
                .unwrap();
            drop(tx);
            let mut data = Vec::new();
            export(xlsx, rx).unwrap().read_to_end(&mut data).unwrap();
            if xlsx {
                assert!(data.starts_with(b"PK"));
                assert!(String::from_utf8_lossy(&data).contains("xl/worksheets/sheet1.xml"));
            } else {
                assert!(data.starts_with(&[239, 187, 191]));
                assert!(String::from_utf8_lossy(&data).contains("'=SUM"));
            }
        }
    }
}

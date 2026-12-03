
#[tokio::test]
async fn l4_independent_webm_sample_conservation() {
    let dir = Temp::new();
    let source = dir.0.join("synthetic.wav");
    let encoded = dir.0.join("encoded.webm");
    let frames = 52020_u32;
    let mut wav = wav_header(frames * 4).to_vec();
    wav[22..24].copy_from_slice(&2_u16.to_le_bytes());
    wav[28..32].copy_from_slice(&64000_u32.to_le_bytes());
    wav[32..34].copy_from_slice(&4_u16.to_le_bytes());
    for frame in 0..frames {
        let sample = ((frame as f64 / 16000.0 * 440.0 * std::f64::consts::TAU).sin() * 4000.0) as i16;
        wav.extend(0_i16.to_le_bytes());
        wav.extend(sample.to_le_bytes());
    }
    fs::write(&source, wav).unwrap();
    encode_fixture(&source, &encoded, "libopus");
    let executor = real_pool(&dir);
    let bytes = fs::read(&encoded).unwrap();
    let mut job = executor.ingest(Uuid::new_v4(), MediaType::Webm, bytes.as_slice(), &CancellationToken::new()).await.unwrap();
    let mut total = 0;
    let mut counts = Vec::new();
    for start in [0, 1000, 2000, 3000, 4000] {
        if let Some(chunk) = job.chunk(start, &CancellationToken::new()).await.unwrap() {
            total += chunk.samples;
            counts.push(chunk.samples);
        }
    }
    println!("L4_WEBM_OBSERVATION expected_samples={} actual_samples={} chunks={:?}", frames, total, counts);
    job.cleanup().unwrap();
    assert_eq!(total, frames as u64, "continuous WebM slicing lost samples");
}

#[tokio::test]
async fn l4_independent_matroska_mime_mismatch_rejected() {
    let dir = Temp::new();
    let source = dir.0.join("synthetic.wav");
    let encoded = dir.0.join("encoded.mkv");
    fs::write(&source, stereo_synthesis()).unwrap();
    encode_fixture(&source, &encoded, "libopus");
    let bytes = fs::read(&encoded).unwrap();
    assert!(bytes.windows(8).any(|b| b == b"matroska"), "fixture must carry Matroska DocType");
    let executor = real_pool(&dir);
    let accepted = match executor.ingest(Uuid::new_v4(), MediaType::Webm, bytes.as_slice(), &CancellationToken::new()).await {
        Ok(mut job) => {
            let accepted = matches!(job.chunk(0, &CancellationToken::new()).await, Ok(Some(_)));
            job.cleanup().unwrap();
            accepted
        }
        Err(MediaError::InvalidMedia | MediaError::UnsupportedMedia) => false,
        Err(_) => panic!("unexpected non-validation failure"),
    };
    println!("L4_MIME_OBSERVATION matroska_as_webm_accepted={}", accepted);
    assert!(!accepted, "Matroska MIME mismatch accepted");
}

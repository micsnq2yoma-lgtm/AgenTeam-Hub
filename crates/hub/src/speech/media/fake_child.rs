// Compiled by the unit tests into a temporary executable. No network, fixture
// recordings, service credentials or caller-controlled command strings.
use std::io::Write;

fn main() {
    let mode = std::env::var("HUB_MEDIA_TEST_MODE").unwrap_or_default();
    match mode.as_str() {
        "probe" => print!("{{\"streams\":[{{\"codec_type\":\"audio\",\"codec_name\":\"pcm_s16le\"}}],\"format\":{{\"duration\":\"90000.001\"}}}}"),
        "pcm" => std::io::stdout().write_all(&[0; 320]).unwrap(),
        "empty" => {},
        "empty_failure" => std::process::exit(4),
        "flood" => {
            for _ in 0..1000 { if std::io::stdout().write_all(&[0; 16384]).is_err() { break; } }
        }
        "stderr" => {
            eprintln!("SYNTHETIC_AUDIO_CANARY SYNTHETIC_TOKEN_CANARY /private/SYNTHETIC_PATH_CANARY");
            std::process::exit(4);
        }
        "environment" => {
            if std::env::var_os("HUB_MEDIA_PARENT_CANARY").is_some()
                || std::env::var_os("FFREPORT").is_some() {
                std::process::exit(5);
            }
            probe();
        }
        "sleep" => std::thread::sleep(std::time::Duration::from_secs(60)),
        "partial_sleep" => {
            std::io::stdout().write_all(&[0; 32]).unwrap();
            std::io::stdout().flush().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        "limits" => limits(),
        "cpu" => loop { std::hint::black_box(7_u64.wrapping_mul(8)); },
        "memory" => {
            let mut blocks = Vec::new();
            loop { blocks.push(vec![1_u8; 16 * 1024 * 1024]); std::hint::black_box(&blocks); }
        }
        "descendant" => {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .env("HUB_MEDIA_TEST_MODE", "sleep").spawn().unwrap();
            let _ = child.wait();
        }
        "orphan" => {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .env("HUB_MEDIA_TEST_MODE", "sleep")
                .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                .spawn().unwrap();
            print!("{}", child.id());
        }
        _ => std::process::exit(6),
    }
}

#[cfg(target_os = "linux")]
fn limits() {
    #[repr(C)]
    struct Limit {
        current: u64,
        maximum: u64,
    }
    unsafe extern "C" {
        fn getrlimit(resource: u32, limit: *mut Limit) -> i32;
    }
    // Linux constants: CPU=0, FSIZE=1, CORE=4, NOFILE=7, AS=9.
    for (resource, expected) in [(0, 120), (1, 0), (4, 0), (7, 64), (9, 1073741824)] {
        let mut limit = Limit {
            current: 0,
            maximum: 0,
        };
        if unsafe { getrlimit(resource, &mut limit) } != 0
            || limit.current != expected
            || limit.maximum != expected
        {
            std::process::exit(7);
        }
    }
    probe();
}
#[cfg(not(target_os = "linux"))]
fn limits() {
    std::process::exit(8);
}

fn probe() {
    print!("{{\"streams\":[{{\"codec_type\":\"audio\",\"codec_name\":\"pcm_s16le\"}}],\"format\":{{\"duration\":\"1.000\"}}}}");
}

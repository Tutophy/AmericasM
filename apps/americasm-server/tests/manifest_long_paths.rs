//! A resource whose client files have long paths must reach the player with every file
//! authorised. The manifest was cut into chunks of eight files whatever their size; eight paths
//! of 150 bytes do not fit one datagram, the chunk was queued unchecked in the join burst, never
//! left, and wedged the Resources lane of the joining player.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use americasm_proto::{ClientTransport, ConnectionStatus};
use americasm_server::{Server, ServerConfig};

const FILES: usize = 10;

fn long_name(i: usize, len: usize) -> String {
    format!("{i:02}{}", "p".repeat(len - 2))
}

fn temp_resources(tag: &str, extra_path_len: Option<usize>) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "am_manifest_long_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let dir = root.join("longpaths");
    std::fs::create_dir_all(dir.join("client")).unwrap();
    let mut names: Vec<String> = (0..FILES)
        .map(|i| format!("client/{}.lua", long_name(i, 150)))
        .collect();
    if let Some(len) = extra_path_len {
        names.push(format!("client/{}.lua", long_name(99, len)));
    }
    for name in &names {
        std::fs::write(dir.join(name), "-- test\n").unwrap();
    }
    let list = names
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");
    std::fs::write(
        dir.join("resource.toml"),
        format!(
            "[resource]\nname = \"longpaths\"\nversion = \"0.1.0\"\nauthor = \"test\"\n\
             dependencies = []\n\n[scripts]\nclient = [{list}]\n"
        ),
    )
    .unwrap();
    root
}

fn run(root: &Path) -> (Vec<String>, ConnectionStatus) {
    let mut server = Server::bind(ServerConfig {
        bind: "127.0.0.1:0".to_owned(),
        tick_rate_hz: 50,
        resources_dir: root.to_path_buf(),
        ensured_resources: vec!["longpaths".to_owned()],
        ..ServerConfig::default()
    })
    .expect("bind server");
    let addr = server.local_addr().to_string();
    let mut client = ClientTransport::new();
    client.connect(&addr, "Alice", 0).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        server.step(Instant::now());
        let _ = client.poll();
        seen = client
            .authenticated_manifests()
            .get("longpaths")
            .map_or_else(Vec::new, |files| files.keys().cloned().collect());
        // The ten long scripts and resource.toml itself.
        if seen.len() > FILES {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    (seen, client.status())
}

fn assert_long_files_listed(seen: &[String]) {
    for i in 0..FILES {
        let name = format!("client/{}.lua", long_name(i, 150));
        assert!(
            seen.contains(&name),
            "file {i} is missing from the manifest ({} listed)",
            seen.len()
        );
    }
}

#[test]
fn long_paths_are_chunked_by_size_and_every_file_is_authorised() {
    let root = temp_resources("fit", None);
    let (seen, status) = run(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(status, ConnectionStatus::Connected);
    assert_long_files_listed(&seen);
}

/// A path that cannot be sent at all (longer than the 192-byte manifest limit) is skipped with a
/// warning; it must not take the rest of the resource down with it.
#[test]
fn a_file_that_cannot_be_listed_does_not_block_the_others() {
    let root = temp_resources("toolong", Some(230));
    let (seen, status) = run(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(status, ConnectionStatus::Connected);
    assert_long_files_listed(&seen);
    let skipped = format!("client/{}.lua", long_name(99, 230));
    assert!(
        !seen.contains(&skipped),
        "the oversize path cannot be on the wire"
    );
}

//! Opt-in proof of concept for cgroup-v2 packet marking and policy routing.
//!
//! Run on a disposable Linux host with iproute2, nftables, util-linux/setpriv,
//! cgroup v2, and non-interactive sudo:
//!
//! DEX_INSPECTOR_CGROUP_ROUTING_POC=1 cargo test --test cgroup_routing_poc -- --nocapture --test-threads=1
//!
//! The test creates three temporary network namespaces, two temporary veth
//! links, two temporary cgroups under /sys/fs/cgroup, and one nftables table
//! inside the application namespace. It does not modify host interfaces,
//! routes, DNS, or the host nftables ruleset. The two short-lived probe
//! processes are moved into their cgroup before they create a network socket.

use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const ENABLE_ENV: &str = "DEX_INSPECTOR_CGROUP_ROUTING_POC";
const CHILD_ENV: &str = "DEX_INSPECTOR_CGROUP_ROUTING_CHILD";
const TEST_NAME: &str = "cgroup_routing_poc";
const DESTINATION: &str = "198.18.0.1:40404";
const SOCKET_TIMEOUT: Duration = Duration::from_secs(3);

#[test]
fn cgroup_routing_poc() {
    if let Ok(mode) = env::var(CHILD_ENV) {
        run_child_mode(&mode);
        return;
    }

    if env::var(ENABLE_ENV).ok().as_deref() != Some("1") {
        eprintln!("skipping cgroup routing POC; set {ENABLE_ENV}=1 to opt in");
        return;
    }

    if !prerequisites_available() {
        return;
    }

    run_parent_poc();
}

fn run_child_mode(mode: &str) {
    match mode {
        "server-a" => run_server("egress-a"),
        "server-b" => run_server("egress-b"),
        "probe-a" => run_probe(Some("egress-a")),
        "probe-b" => run_probe(Some("egress-b")),
        "probe-unmarked" => run_probe(None),
        other => panic!("unknown POC child mode: {other}"),
    }
}

fn run_server(response: &str) {
    let listener = TcpListener::bind(DESTINATION).expect("POC server bind failed");
    println!("POC_SERVER_READY");
    io::stdout().flush().expect("flush server readiness marker");

    let (mut stream, _) = listener.accept().expect("POC server accept failed");
    stream
        .write_all(response.as_bytes())
        .expect("POC server response failed");
}

fn run_probe(expected_response: Option<&str>) {
    println!("POC_PROBE_PID={}", std::process::id());
    io::stdout().flush().expect("flush probe PID marker");

    let mut release = [0_u8; 1];
    io::stdin()
        .read_exact(&mut release)
        .expect("parent did not release the probe");

    match expected_response {
        Some(expected) => {
            let mut stream = TcpStream::connect_timeout(
                &DESTINATION.parse().expect("valid POC destination"),
                SOCKET_TIMEOUT,
            )
            .expect("marked probe could not reach its selected egress");
            stream
                .set_read_timeout(Some(SOCKET_TIMEOUT))
                .expect("set POC response timeout");
            let mut response = String::new();
            stream
                .read_to_string(&mut response)
                .expect("read POC server response");
            assert_eq!(response, expected, "probe reached the wrong egress");
            println!("POC_ROUTE_OK={response}");
        }
        None => {
            let result = TcpStream::connect_timeout(
                &DESTINATION.parse().expect("valid POC destination"),
                SOCKET_TIMEOUT,
            );
            assert!(
                result.is_err(),
                "unmarked traffic unexpectedly reached an egress; fail-closed behavior is broken"
            );
            println!("POC_UNMARKED_BLOCKED");
        }
    }
}

fn prerequisites_available() -> bool {
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
        report_skip("a unified cgroup-v2 hierarchy is not mounted at /sys/fs/cgroup");
        return false;
    }

    if Command::new("ip").arg("-Version").output().is_err() {
        report_skip("iproute2 is not installed");
        return false;
    }

    if Command::new("nft").arg("--version").output().is_err() {
        report_skip("nftables is not installed");
        return false;
    }

    if Command::new("nsenter").arg("--version").output().is_err() {
        report_skip("nsenter from util-linux is not installed");
        return false;
    }

    if Command::new("setpriv").arg("--version").output().is_err() {
        report_skip("setpriv from util-linux is not installed");
        return false;
    }

    match sudo_output("true", &[]) {
        Ok(output) if output.status.success() => true,
        _ => {
            report_skip("non-interactive sudo is unavailable");
            false
        }
    }
}

fn run_parent_poc() {
    let suffix = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is before Unix epoch")
            .as_nanos()
            % 1_000_000
    );
    let app_ns = format!("di-app-{suffix}");
    let egress_a_ns = format!("di-eg-a-{suffix}");
    let egress_b_ns = format!("di-eg-b-{suffix}");
    let cgroup_a = format!("dex-inspector-poc-a-{suffix}");
    let cgroup_b = format!("dex-inspector-poc-b-{suffix}");
    let cgroup_a_path = Path::new("/sys/fs/cgroup").join(&cgroup_a);
    let cgroup_b_path = Path::new("/sys/fs/cgroup").join(&cgroup_b);

    let mut resources = POCResources::default();

    for namespace in [&app_ns, &egress_a_ns, &egress_b_ns] {
        let args = vec!["netns".to_owned(), "add".to_owned(), namespace.clone()];
        match sudo_output("ip", &args) {
            Ok(output) if output.status.success() => {
                resources.namespaces.push(namespace.clone());
            }
            Ok(output) => {
                report_skip(&format!(
                    "could not create disposable network namespace '{namespace}': {}",
                    output_text(&output)
                ));
                return;
            }
            Err(error) => {
                report_skip(&format!("could not execute ip netns: {error}"));
                return;
            }
        }
    }

    for cgroup_path in [&cgroup_a_path, &cgroup_b_path] {
        let args = vec![cgroup_path.to_string_lossy().into_owned()];
        match sudo_output("mkdir", &args) {
            Ok(output) if output.status.success() => {
                resources.cgroups.push(cgroup_path.clone());
            }
            Ok(output) => {
                report_skip(&format!(
                    "could not create temporary cgroup '{}': {}",
                    cgroup_path.display(),
                    output_text(&output)
                ));
                return;
            }
            Err(error) => {
                report_skip(&format!("could not create temporary cgroup: {error}"));
                return;
            }
        }
    }

    setup_topology(&app_ns, &egress_a_ns, &egress_b_ns);

    let nft_script = format!(
        "table inet dex_inspector_poc {{\n\
         chain output {{\n\
         type route hook output priority mangle; policy drop;\n\
         socket cgroupv2 level 1 \"{cgroup_a}\" meta mark set 0x51 accept\n\
         socket cgroupv2 level 1 \"{cgroup_b}\" meta mark set 0x52 accept\n\
         }}\n\
         }}\n"
    );
    // Enter only the network namespace. "ip netns exec" also creates a
    // mount namespace, which can hide the host cgroup-v2 mount from nft.
    let nft_args = vec![
        format!("--net=/run/netns/{app_ns}"),
        "nft".to_owned(),
        "-f".to_owned(),
        "-".to_owned(),
    ];
    let nft_result = sudo_stdin("nsenter", &nft_args, nft_script.as_bytes())
        .expect("could not execute nftables in the application namespace");
    if !nft_result.status.success() {
        let message = output_text(&nft_result);
        if message.contains("Operation not supported")
            || message.contains("not supported")
            || message.contains("No such file or directory")
        {
            report_skip(&format!(
                "kernel/nftables does not support the cgroup-v2 socket expression: {message}"
            ));
            return;
        }
        panic!("failed to install isolated POC nftables rules: {message}");
    }

    let mut server_a = spawn_namespace_child(&egress_a_ns, "server-a", false);
    wait_for_marker(&mut server_a, "POC_SERVER_READY");
    let mut server_b = spawn_namespace_child(&egress_b_ns, "server-b", false);
    wait_for_marker(&mut server_b, "POC_SERVER_READY");

    run_probe_in_cgroup(&app_ns, "probe-a", &cgroup_a_path);
    run_probe_in_cgroup(&app_ns, "probe-b", &cgroup_b_path);
    run_unmarked_probe(&app_ns);

    wait_for_success(&mut server_a, "egress-a server");
    wait_for_success(&mut server_b, "egress-b server");
    eprintln!(
        "cgroup routing POC passed: cgroup A used egress A, cgroup B used egress B, and unmarked traffic was dropped"
    );
}

fn setup_topology(app_ns: &str, egress_a_ns: &str, egress_b_ns: &str) {
    add_veth_link(
        app_ns,
        egress_a_ns,
        "da0",
        "pa0",
        "10.41.1.2/24",
        "10.41.1.1/24",
    );
    add_veth_link(
        app_ns,
        egress_b_ns,
        "db0",
        "pb0",
        "10.41.2.2/24",
        "10.41.2.1/24",
    );

    ip_in(egress_a_ns, &["addr", "add", "198.18.0.1/32", "dev", "lo"]);
    ip_in(egress_b_ns, &["addr", "add", "198.18.0.1/32", "dev", "lo"]);
    ip_in(egress_a_ns, &["link", "set", "lo", "up"]);
    ip_in(egress_b_ns, &["link", "set", "lo", "up"]);

    ip_in(
        app_ns,
        &[
            "route",
            "add",
            "10.41.1.0/24",
            "dev",
            "da0",
            "scope",
            "link",
            "table",
            "101",
        ],
    );
    ip_in(
        app_ns,
        &[
            "route",
            "add",
            "10.41.2.0/24",
            "dev",
            "db0",
            "scope",
            "link",
            "table",
            "102",
        ],
    );
    ip_in(
        app_ns,
        &[
            "route",
            "add",
            "default",
            "via",
            "10.41.1.1",
            "dev",
            "da0",
            "table",
            "101",
        ],
    );
    ip_in(
        app_ns,
        &[
            "route",
            "add",
            "default",
            "via",
            "10.41.2.1",
            "dev",
            "db0",
            "table",
            "102",
        ],
    );

    // The first route lookup happens before the nftables output hook. This
    // narrow bootstrap route lets the packet reach the route chain; the chain
    // then reroutes marked cgroups and drops every unmarked packet.
    ip_in(
        app_ns,
        &[
            "route",
            "add",
            "198.18.0.1/32",
            "via",
            "10.41.1.1",
            "dev",
            "da0",
            "src",
            "10.41.1.2",
        ],
    );

    // Egress B must be able to return traffic to the source selected by the
    // bootstrap route, even when the packet is rerouted through the B veth.
    ip_in(
        egress_b_ns,
        &[
            "route",
            "add",
            "10.41.1.2/32",
            "via",
            "10.41.2.2",
            "dev",
            "pb0",
        ],
    );

    ip_in(
        app_ns,
        &[
            "rule",
            "add",
            "priority",
            "1001",
            "fwmark",
            "0x51/0xff",
            "lookup",
            "101",
        ],
    );
    ip_in(
        app_ns,
        &[
            "rule",
            "add",
            "priority",
            "1002",
            "fwmark",
            "0x52/0xff",
            "lookup",
            "102",
        ],
    );
}

fn add_veth_link(
    app_ns: &str,
    egress_ns: &str,
    app_device: &str,
    peer_device: &str,
    app_address: &str,
    peer_address: &str,
) {
    ip(&[
        "link",
        "add",
        app_device,
        "type",
        "veth",
        "peer",
        "name",
        peer_device,
    ]);
    ip(&["link", "set", app_device, "netns", app_ns]);
    ip(&["link", "set", peer_device, "netns", egress_ns]);

    ip_in(app_ns, &["addr", "add", app_address, "dev", app_device]);
    ip_in(
        egress_ns,
        &["addr", "add", peer_address, "dev", peer_device],
    );
    ip_in(app_ns, &["link", "set", app_device, "up"]);
    ip_in(egress_ns, &["link", "set", peer_device, "up"]);
    ip_in(app_ns, &["link", "set", "lo", "up"]);
}

fn ip(args: &[&str]) {
    let owned = args
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    run_sudo_checked("ip", &owned);
}

fn ip_in(namespace: &str, args: &[&str]) {
    let mut owned = vec!["-n".to_owned(), namespace.to_owned()];
    owned.extend(args.iter().map(|value| (*value).to_owned()));
    run_sudo_checked("ip", &owned);
}

fn run_probe_in_cgroup(namespace: &str, mode: &str, cgroup: &Path) {
    let mut probe = spawn_namespace_child(namespace, mode, true);
    let pid = wait_for_probe_pid(&mut probe);
    move_process_to_cgroup(pid, cgroup);
    release_probe(&mut probe);
    wait_for_success(&mut probe, mode);
}

fn run_unmarked_probe(namespace: &str) {
    let mut probe = spawn_namespace_child(namespace, "probe-unmarked", true);
    let _pid = wait_for_probe_pid(&mut probe);
    release_probe(&mut probe);
    wait_for_success(&mut probe, "unmarked probe");
}

fn spawn_namespace_child(namespace: &str, mode: &str, drop_privileges: bool) -> ManagedChild {
    let executable = env::current_exe().expect("test executable path should be available");
    let mut args = vec!["netns".to_owned(), "exec".to_owned(), namespace.to_owned()];

    if drop_privileges {
        let (uid, gid) = current_real_ids();
        args.push("setpriv".to_owned());
        args.push(format!("--reuid={uid}"));
        args.push(format!("--regid={gid}"));
        args.push("--init-groups".to_owned());
        args.push("--".to_owned());
    }

    args.push("env".to_owned());
    args.push(format!("{CHILD_ENV}={mode}"));
    args.push(executable.to_string_lossy().into_owned());
    args.extend([
        "--exact".to_owned(),
        TEST_NAME.to_owned(),
        "--nocapture".to_owned(),
    ]);

    let mut command = Command::new("sudo");
    command
        .arg("-n")
        .arg("ip")
        .args(args)
        .stdin(if mode.starts_with("probe-") {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    ManagedChild {
        child: command.spawn().expect("could not spawn POC child"),
    }
}

fn current_real_ids() -> (String, String) {
    let status = fs::read_to_string("/proc/self/status").expect("read current process status");
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("current real UID is available");
    let gid = status
        .lines()
        .find(|line| line.starts_with("Gid:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect("current real GID is available");
    (uid.to_owned(), gid.to_owned())
}

fn wait_for_marker(child: &mut ManagedChild, marker: &str) {
    let stdout = child
        .child
        .stdout
        .take()
        .expect("POC child stdout should be piped");
    let marker = marker.to_owned();
    let thread_marker = marker.clone();
    let (sender, receiver) = mpsc::channel();

    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) if line.contains(&thread_marker) => {
                    let _ = sender.send(true);
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = sender.send(false);
    });

    assert!(
        receiver
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or(false),
        "POC child did not report readiness: {marker}"
    );
}

fn wait_for_probe_pid(child: &mut ManagedChild) -> u32 {
    let stdout = child
        .child
        .stdout
        .take()
        .expect("POC child stdout should be piped");
    let (sender, receiver) = mpsc::channel();

    thread::spawn(move || {
        let mut reported_pid = false;
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if !reported_pid {
                if let Some(value) = line.split("POC_PROBE_PID=").nth(1) {
                    let pid = value
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<u32>().ok());
                    let _ = sender.send(pid);
                    reported_pid = true;
                }
            }
        }
        if !reported_pid {
            let _ = sender.send(None);
        }
    });

    receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("timed out waiting for probe PID")
        .expect("probe exited before reporting its PID")
}

fn move_process_to_cgroup(pid: u32, cgroup: &Path) {
    let cgroup_procs = cgroup.join("cgroup.procs");
    let mut command = Command::new("sudo");
    command
        .args(["-n", "tee"])
        .arg(&cgroup_procs)
        .stdin(Stdio::piped())
        .stdout(Stdio::null());

    let mut child = command.spawn().expect("could not start cgroup assignment");
    child
        .stdin
        .take()
        .expect("tee stdin should be piped")
        .write_all(pid.to_string().as_bytes())
        .expect("write probe PID to cgroup.procs");
    let status = child.wait().expect("wait for cgroup assignment");
    assert!(
        status.success(),
        "could not move probe PID {pid} into cgroup"
    );
}

fn release_probe(child: &mut ManagedChild) {
    child
        .child
        .stdin
        .take()
        .expect("probe stdin should be piped")
        .write_all(b"x")
        .expect("release probe process");
}

fn wait_for_success(child: &mut ManagedChild, label: &str) {
    let status = child.child.wait().expect("wait for POC child");
    assert!(status.success(), "{label} failed with status {status}");
}

struct ManagedChild {
    child: Child,
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[derive(Default)]
struct POCResources {
    namespaces: Vec<String>,
    cgroups: Vec<PathBuf>,
}

impl Drop for POCResources {
    fn drop(&mut self) {
        for path in self.cgroups.iter().rev() {
            let args = vec![path.to_string_lossy().into_owned()];
            match sudo_output("rmdir", &args) {
                Ok(output) if output.status.success() => {}
                Ok(output) => eprintln!(
                    "warning: failed to remove temporary cgroup '{}': {}",
                    path.display(),
                    output_text(&output)
                ),
                Err(error) => eprintln!(
                    "warning: could not execute cgroup cleanup for '{}': {error}",
                    path.display()
                ),
            }
        }

        for namespace in self.namespaces.iter().rev() {
            let args = vec!["netns".to_owned(), "del".to_owned(), namespace.clone()];
            match sudo_output("ip", &args) {
                Ok(output) if output.status.success() => {}
                Ok(output) => eprintln!(
                    "warning: failed to remove temporary namespace '{namespace}': {}",
                    output_text(&output)
                ),
                Err(error) => eprintln!(
                    "warning: could not execute namespace cleanup for '{namespace}': {error}"
                ),
            }
        }
    }
}

fn run_sudo_checked(program: &str, args: &[String]) {
    let output = sudo_output(program, args).expect("could not execute privileged POC command");
    assert!(
        output.status.success(),
        "POC command failed: sudo -n {program} {}\n{}",
        args.join(" "),
        output_text(&output)
    );
}

fn sudo_output(program: &str, args: &[String]) -> io::Result<Output> {
    Command::new("sudo")
        .arg("-n")
        .arg(program)
        .args(args)
        .output()
}

fn sudo_stdin(program: &str, args: &[String], input: &[u8]) -> io::Result<Output> {
    let mut child = Command::new("sudo")
        .arg("-n")
        .arg(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    child
        .stdin
        .take()
        .expect("privileged command stdin should be piped")
        .write_all(input)?;

    child.wait_with_output()
}

fn output_text(output: &Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

fn report_skip(reason: &str) {
    eprintln!("skipping cgroup routing POC: {reason}");
}

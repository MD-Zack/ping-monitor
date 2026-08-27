#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use image::{ImageBuffer, Rgba};
use tao::{
    event::{Event, StartCause},
    event_loop::{ControlFlow, EventLoop},
};

use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    TrayIconBuilder,
};

use windows::Win32::{
    Foundation::ERROR_SUCCESS,
    NetworkManagement::IpHelper::{
        GetIfTable2,
        FreeMibTable,
        MIB_IF_TABLE2,
    },
    System::Registry::{
        RegCloseKey,
        RegOpenKeyExW,
        RegQueryValueExW,
        HKEY_CURRENT_USER,
        KEY_READ,
        REG_SZ,
    },
};

const PING_INTERVAL: Duration = Duration::from_secs(2);
const TRAFFIC_INTERVAL: Duration = Duration::from_secs(1);
const PUBLIC_IP_INTERVAL: Duration = Duration::from_secs(180);
const TOOLTIP_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Clone)]
struct NetworkState {
    target: String,

    online: bool,

    ping_ms: Option<u128>,
    ttl: Option<u8>,

    upload_speed: u64,
    download_speed: u64,

    session_upload: u64,
    session_download: u64,

    day_upload: u64,
    day_download: u64,

    week_upload: u64,
    week_download: u64,

    month_upload: u64,
    month_download: u64,

    session_start: Option<Instant>,

    vpn: bool,
    vpn_name: String,
    vpn_protocol: String,

    proxy: bool,
    proxy_name: String,

    public_ip: String,
    country: String,

    tls: String,

    last_upload: u64,
    last_download: u64,

    last_connected: bool,
}

impl Default for NetworkState {
    fn default() -> Self {
        Self {
            target: "8.8.8.8".to_string(),

            online: false,

            ping_ms: None,
            ttl: None,

            upload_speed: 0,
            download_speed: 0,

            session_upload: 0,
            session_download: 0,

            day_upload: 0,
            day_download: 0,

            week_upload: 0,
            week_download: 0,

            month_upload: 0,
            month_download: 0,

            session_start: None,

            vpn: false,
            vpn_name: String::new(),
            vpn_protocol: String::new(),

            proxy: false,
            proxy_name: String::new(),

            public_ip: String::new(),
            country: String::new(),

            tls: String::new(),

            last_upload: 0,
            last_download: 0,

            last_connected: false,
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }

    if bytes < 1024 * 1024 {
        return format!("{:.1} KB", bytes as f64 / 1024.0);
    }

    if bytes < 1024 * 1024 * 1024 {
        return format!("{:.1} MB", bytes as f64 / 1024.0 / 1024.0);
    }

    format!(
        "{:.2} GB",
        bytes as f64 / 1024.0 / 1024.0 / 1024.0
    )
}

fn format_speed(bytes: u64) -> String {
    format!("{}/s", format_bytes(bytes))
}


// ------------------------------------------------------------
// WINDOWS NETWORK COUNTERS
// ------------------------------------------------------------

fn network_counters() -> (u64, u64) {
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();

        if GetIfTable2(&mut table_ptr).is_err() {
            return (0, 0);
        }

        if table_ptr.is_null() {
            return (0, 0);
        }

        let table = &*table_ptr;

        let mut upload = 0u64;
        let mut download = 0u64;

        for i in 0..table.NumEntries {
            let row = &table.Table[i as usize];

            upload = upload.saturating_add(row.OutOctets);
            download = download.saturating_add(row.InOctets);
        }

        FreeMibTable(table_ptr as _);

        (upload, download)
    }
}


// ------------------------------------------------------------
// PING
// ------------------------------------------------------------

fn ping_target(target: &str) -> (Option<u128>, Option<u8>) {
    let start = Instant::now();

    let output = std::process::Command::new("ping")
        .args([
            "-n",
            "1",
            "-w",
            "1500",
            target,
        ])
        .output();

    let output = match output {
        Ok(value) => value,
        Err(_) => return (None, None),
    };

    if !output.status.success() {
        return (None, None);
    }

    let elapsed = start.elapsed().as_millis();

    let text = String::from_utf8_lossy(&output.stdout);

    let ttl = find_ttl(&text);

    (Some(elapsed), ttl)
}

fn find_ttl(text: &str) -> Option<u8> {
    for part in text.split_whitespace() {
        let upper = part.to_ascii_uppercase();

        if let Some(value) = upper.strip_prefix("TTL=") {
            if let Ok(ttl) = value.parse::<u8>() {
                return Some(ttl);
            }
        }
    }

    None
}


// ------------------------------------------------------------
// WINDOWS PROXY
// ------------------------------------------------------------

fn get_proxy() -> (bool, String) {
    unsafe {
        let key_path: Vec<u16> =
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\0"
                .encode_utf16()
                .collect();

        let mut key =
            windows::Win32::System::Registry::HKEY::default();

        let result = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            windows::core::PCWSTR(key_path.as_ptr()),
            Some(0),
            KEY_READ,
            &mut key,
        );

        if result.is_err() {
            return (false, String::new());
        }

        let value_name: Vec<u16> =
            "ProxyServer\0"
                .encode_utf16()
                .collect();

        let mut data_type = 0u32;

        let mut size = 4096u32;

        let mut buffer =
            vec![0u8; size as usize];

        let result = RegQueryValueExW(
            key,
            windows::core::PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buffer.as_mut_ptr()),
            Some(&mut size),
        );

        RegCloseKey(key);

        if result != ERROR_SUCCESS {
            return (false, String::new());
        }

        if data_type != REG_SZ.0 {
            return (false, String::new());
        }

        let wide = std::slice::from_raw_parts(
            buffer.as_ptr() as *const u16,
            (size / 2) as usize,
        );

        let value =
            String::from_utf16_lossy(wide)
                .trim_end_matches('\0')
                .to_string();

        if value.is_empty() {
            (false, String::new())
        } else {
            (true, value)
        }
    }
}


// ------------------------------------------------------------
// VPN DETECTION
// ------------------------------------------------------------

fn detect_vpn() -> (bool, String, String) {
    let output =
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | Select-Object -ExpandProperty Name",
            ])
            .output();

    let output = match output {
        Ok(value) => value,
        Err(_) => {
            return (
                false,
                String::new(),
                String::new(),
            )
        }
    };

    let text =
        String::from_utf8_lossy(&output.stdout);

    let vpn_names = [
        "windscribe",
        "wireguard",
        "wintun",
        "openvpn",
        "tap",
        "nordvpn",
        "nordlynx",
        "protonvpn",
        "surfshark",
        "expressvpn",
        "tailscale",
        "zerotier",
    ];

    for line in text.lines() {
        let name = line.trim();

        let lower = name.to_lowercase();

        if vpn_names
            .iter()
            .any(|x| lower.contains(x))
        {
            let protocol =
                if lower.contains("wireguard")
                    || lower.contains("wintun")
                {
                    "WireGuard"
                } else if lower.contains("openvpn")
                    || lower.contains("tap")
                {
                    "OpenVPN"
                } else {
                    "VPN"
                };

            return (
                true,
                name.to_string(),
                protocol.to_string(),
            );
        }
    }

    (
        false,
        String::new(),
        String::new(),
    )
}


// ------------------------------------------------------------
// PUBLIC IP + COUNTRY
// ------------------------------------------------------------

fn public_ip() -> Option<(String, String)> {
    let response =
        ureq::get("https://ipwho.is/")
            .call()
            .ok()?;

    let text =
        response.into_body()
            .read_to_string()
            .ok()?;

    let ip =
        json_value(&text, "ip")?;

    let country =
        json_value(&text, "country")
            .unwrap_or_else(|| "Unknown".to_string());

    Some((ip, country))
}

fn json_value(
    text: &str,
    key: &str,
) -> Option<String> {
    let pattern =
        format!("\"{}\":\"", key);

    let start =
        text.find(&pattern)?
            + pattern.len();

    let remaining =
        &text[start..];

    let end =
        remaining.find('"')?;

    Some(
        remaining[..end]
            .to_string()
    )
}


// ------------------------------------------------------------
// TLS
// ------------------------------------------------------------

fn tls_status(target: &str) -> String {
    let host =
        target
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or(target);

    let host =
        host.split(':')
            .next()
            .unwrap_or(host);

    let address =
        format!("{}:443", host);

    let addresses =
        match std::net::ToSocketAddrs::to_socket_addrs(
            &address
        ) {
            Ok(value) => value,
            Err(_) => {
                return "TLS unavailable".to_string()
            }
        };

    for socket in addresses {
        if std::net::TcpStream::connect_timeout(
            &socket,
            Duration::from_secs(2),
        )
        .is_ok()
        {
            return "TLS/443 reachable".to_string();
        }
    }

    "TLS unavailable".to_string()
}


// ------------------------------------------------------------
// SESSION
// ------------------------------------------------------------

fn reset_session(state: &mut NetworkState) {
    state.session_upload = 0;
    state.session_download = 0;
    state.session_start = Some(Instant::now());
}

fn session_duration(state: &NetworkState) -> String {
    match state.session_start {
        Some(start) => {
            let seconds =
                start.elapsed().as_secs();

            let hours = seconds / 3600;
            let minutes =
                (seconds % 3600) / 60;
            let seconds =
                seconds % 60;

            format!(
                "{:02}:{:02}:{:02}",
                hours,
                minutes,
                seconds
            )
        }

        None => "00:00:00".to_string(),
    }
}


// ------------------------------------------------------------
// UPDATE TRAFFIC
// ------------------------------------------------------------

fn update_traffic(
    state: &mut NetworkState
) {
    let (upload, download) =
        network_counters();

    if state.last_upload == 0
        && state.last_download == 0
    {
        state.last_upload = upload;
        state.last_download = download;

        return;
    }

    let upload_delta =
        upload.saturating_sub(
            state.last_upload
        );

    let download_delta =
        download.saturating_sub(
            state.last_download
        );

    state.last_upload = upload;
    state.last_download = download;

    state.upload_speed =
        upload_delta;

    state.download_speed =
        download_delta;

    state.session_upload +=
        upload_delta;

    state.session_download +=
        download_delta;

    state.day_upload +=
        upload_delta;

    state.day_download +=
        download_delta;

    state.week_upload +=
        upload_delta;

    state.week_download +=
        download_delta;

    state.month_upload +=
        upload_delta;

    state.month_download +=
        download_delta;
}


// ------------------------------------------------------------
// CONNECTION UPDATE
// ------------------------------------------------------------

fn update_connection(
    state: &mut NetworkState
) {
    let (ping, ttl) =
        ping_target(&state.target);

    let connected =
        ping.is_some();

    state.ping_ms =
        ping;

    state.ttl =
        ttl;

    state.online =
        connected;

    if connected != state.last_connected {
        reset_session(state);

        state.last_connected =
            connected;
    }

    let (vpn, vpn_name, protocol) =
        detect_vpn();

    state.vpn =
        vpn;

    state.vpn_name =
        vpn_name;

    state.vpn_protocol =
        protocol;

    let (proxy, proxy_name) =
        get_proxy();

    state.proxy =
        proxy;

    state.proxy_name =
        proxy_name;

    if connected {
        state.tls =
            tls_status(&state.target);
    }
}


// ------------------------------------------------------------
// TRAY ICON
// ------------------------------------------------------------

fn create_icon() -> tray_icon::Icon {
    let size = 32u32;

    let mut image =
        ImageBuffer::<
            Rgba<u8>,
            Vec<u8>,
        >::new(size, size);

    for pixel in image.pixels_mut() {
        *pixel =
            Rgba([
                0,
                120,
                215,
                255,
            ]);
    }

    tray_icon::Icon::from_rgba(
        image.into_raw(),
        size,
        size,
    )
    .expect("Unable to create tray icon")
}


// ------------------------------------------------------------
// TOOLTIP
// ------------------------------------------------------------

fn make_tooltip(
    state: &NetworkState,
    mode: usize,
) -> String {
    if !state.online {
        return format!(
            "Ping Monitor\n\
             Network not connected"
        );
    }

    match mode % 8 {
        0 => format!(
            "↑ {}   ↓ {}",
            format_speed(
                state.upload_speed
            ),
            format_speed(
                state.download_speed
            )
        ),

        1 => format!(
            "Session\n\
             ↑ {}\n\
             ↓ {}\n\
             Duration {}",
            format_bytes(
                state.session_upload
            ),
            format_bytes(
                state.session_download
            ),
            session_duration(state)
        ),

        2 => format!(
            "Ping: {} ms\nTTL: {}",
            state.ping_ms
                .map(|x| x.to_string())
                .unwrap_or_else(
                    || "-".to_string()
                ),

            state.ttl
                .map(|x| x.to_string())
                .unwrap_or_else(
                    || "-".to_string()
                )
        ),

        3 => {
            if state.vpn {
                format!(
                    "VPN: {}\n\
                     Country: {}\n\
                     IP: {}",
                    state.vpn_name,
                    state.country,
                    state.public_ip
                )
            } else {
                format!(
                    "Internet\n\
                     Country: {}\n\
                     IP: {}",
                    state.country,
                    state.public_ip
                )
            }
        }

        4 => {
            if state.vpn {
                format!(
                    "VPN: {}\n\
                     Protocol: {}",
                    state.vpn_name,
                    state.vpn_protocol
                )
            } else if state.proxy {
                format!(
                    "Proxy\n{}",
                    state.proxy_name
                )
            } else {
                "Direct connection".to_string()
            }
        }

        5 => format!(
            "TLS\n{}",
            state.tls
        ),

        6 => format!(
            "Today\n\
             ↑ {}\n\
             ↓ {}",
            format_bytes(
                state.day_upload
            ),
            format_bytes(
                state.day_download
            )
        ),

        _ => format!(
            "Month\n\
             ↑ {}\n\
             ↓ {}",
            format_bytes(
                state.month_upload
            ),
            format_bytes(
                state.month_download
            )
        ),
    }
}


// ------------------------------------------------------------
// WINDOWS STARTUP
// ------------------------------------------------------------

fn enable_startup() {
    let exe =
        match std::env::current_exe() {
            Ok(value) => value,
            Err(_) => return,
        };

    let command =
        format!(
            "\"{}\"",
            exe.display()
        );

    let script =
        format!(
            "Set-ItemProperty \
             -Path \
             'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' \
             -Name 'PingMonitor' \
             -Value '{}'",

            command.replace(
                '\'',
                "''"
            )
        );

    let _ =
        std::process::Command::new(
            "powershell"
        )
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .output();
}


// ------------------------------------------------------------
// MAIN
// ------------------------------------------------------------

fn main() {
    let event_loop =
        EventLoop::new();

    let menu =
        Menu::new();

    let title =
        MenuItem::new(
            "Ping Monitor",
            false,
            None
        );

    let target =
        MenuItem::new(
            "Target: 8.8.8.8",
            false,
            None
        );

    let exit =
        MenuItem::new(
            "Exit",
            true,
            None
        );

    menu.append(&title)
        .ok();

    menu.append(&target)
        .ok();

    menu.append(
        &PredefinedMenuItem::separator()
    )
    .ok();

    menu.append(&exit)
        .ok();

    let tray =
        TrayIconBuilder::new()
            .with_icon(create_icon())
            .with_tooltip(
                "Ping Monitor\nStarting..."
            )
            .with_menu(
                Box::new(menu)
            )
            .build()
            .expect(
                "Unable to create tray"
            );

    let state =
        Arc::new(
            Mutex::new(
                NetworkState::default()
            )
        );

    enable_startup();

    let worker_state =
        Arc::clone(&state);

    thread::spawn(move || {
        let mut last_ping =
            Instant::now()
                .checked_sub(
                    PING_INTERVAL
                )
                .unwrap_or_else(
                    Instant::now
                );

        let mut last_public_ip =
            Instant::now()
                .checked_sub(
                    PUBLIC_IP_INTERVAL
                )
                .unwrap_or_else(
                    Instant::now
                );

        loop {
            {
                let mut state =
                    worker_state
                        .lock()
                        .unwrap();

                update_traffic(
                    &mut state
                );

                if last_ping.elapsed()
                    >= PING_INTERVAL
                {
                    update_connection(
                        &mut state
                    );

                    last_ping =
                        Instant::now();
                }

                if last_public_ip.elapsed()
                    >= PUBLIC_IP_INTERVAL
                {
                    if let Some(
                        (ip, country)
                    ) = public_ip()
                    {
                        state.public_ip =
                            ip;

                        state.country =
                            country;
                    }

                    last_public_ip =
                        Instant::now();
                }
            }

            thread::sleep(
                TRAFFIC_INTERVAL
            );
        }
    });

    let menu_receiver =
        MenuEvent::receiver();

    let mut tooltip_mode =
        0usize;

    let mut last_tooltip =
        Instant::now();

    event_loop.run(
        move |event, _, control_flow| {
            *control_flow =
                ControlFlow::WaitUntil(
                    Instant::now()
                        + Duration::from_millis(
                            500
                        )
                );

            match event {
                Event::NewEvents(
                    StartCause::Init
                ) => {}

                Event::NewEvents(_) => {
                    if last_tooltip.elapsed()
                        >= TOOLTIP_INTERVAL
                    {
                        tooltip_mode =
                            tooltip_mode
                                .wrapping_add(1);

                        last_tooltip =
                            Instant::now();

                        if let Ok(state) =
                            state.lock()
                        {
                            let text =
                                make_tooltip(
                                    &state,
                                    tooltip_mode
                                );

                            let _ =
                                tray.set_tooltip(
                                    Some(text)
                                );
                        }
                    }
                }

                Event::AboutToWait => {
                    while let Ok(event) =
                        menu_receiver
                            .try_recv()
                    {
                        if event.id()
                            == exit.id()
                        {
                            *control_flow =
                                ControlFlow::Exit;

                            return;
                        }
                    }
                }

                _ => {}
            }
        }
    );
}
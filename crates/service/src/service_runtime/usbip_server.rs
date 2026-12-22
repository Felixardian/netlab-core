// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// USB/IP URB forwarding loop after a successful dynamic
/// import (kernel usbip protocol: CMD_SUBMIT/CMD_UNLINK ->
/// RET_SUBMIT/RET_UNLINK, 48-byte headers).
pub(crate) async fn usbip_forward_urbs(
    _engine: Arc<ServiceManager>,
    stream: BoxStream,
    device: Arc<UsbipProvidedDevice>,
) {
    device.attached.store(true, Ordering::Relaxed);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let (ret_tx, mut ret_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let writer = runtime::spawn_scoped(async move {
        while let Some(frame) = ret_rx.recv().await {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });
    let inflight: Arc<Mutex<HashMap<u32, u8>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut header = [0u8; 48];
    while read_half.read_exact(&mut header).await.is_ok() {
        let u32_at =
            |offset: usize| u32::from_be_bytes(header[offset..offset + 4].try_into().unwrap());
        let command = u32_at(0);
        let seqnum = u32_at(4);
        let direction = u32_at(12);
        let ep = u32_at(16);
        match command {
            1 => {
                // CMD_SUBMIT
                let transfer_flags = u32_at(20);
                let transfer_buffer_length = u32_at(24);
                let start_frame = u32_at(28) as i32;
                let number_of_packets = u32_at(32) as i32;
                let interval = u32_at(36) as i32;
                let mut setup = [0u8; 8];
                setup.copy_from_slice(&header[40..48]);
                let endpoint = (ep as u8) | if direction == 1 { 0x80 } else { 0 };
                let mut out_data = Vec::new();
                if direction == 0 && transfer_buffer_length > 0 {
                    out_data = vec![0u8; transfer_buffer_length as usize];
                    if read_half.read_exact(&mut out_data).await.is_err() {
                        break;
                    }
                }
                let mut iso_packets = Vec::new();
                if number_of_packets > 0 {
                    let mut iso_buf = vec![0u8; number_of_packets as usize * 16];
                    if read_half.read_exact(&mut iso_buf).await.is_err() {
                        break;
                    }
                    for chunk in iso_buf.as_chunks::<16>().0 {
                        let get =
                            |o: usize| i32::from_be_bytes(chunk[o..o + 4].try_into().unwrap());
                        iso_packets.push((get(0), get(4), get(8), get(12)));
                    }
                }
                inflight.lock().unwrap().insert(seqnum, endpoint);
                let device = device.clone();
                let ret_tx = ret_tx.clone();
                let inflight = inflight.clone();
                runtime::spawn_scoped(async move {
                    let result = device
                        .submit(
                            endpoint,
                            transfer_flags,
                            setup,
                            transfer_buffer_length,
                            out_data,
                            number_of_packets,
                            start_frame,
                            interval,
                            iso_packets,
                        )
                        .await;
                    inflight.lock().unwrap().remove(&seqnum);
                    let mut frame = Vec::with_capacity(48);
                    frame.extend_from_slice(&3u32.to_be_bytes()); // RET_SUBMIT
                    frame.extend_from_slice(&seqnum.to_be_bytes());
                    frame.extend_from_slice(&0u32.to_be_bytes());
                    frame.extend_from_slice(&direction.to_be_bytes());
                    frame.extend_from_slice(&ep.to_be_bytes());
                    match result {
                        Ok(response) => {
                            frame.extend_from_slice(&response.status.to_be_bytes());
                            let actual = if response.actual_length >= 0 {
                                response.actual_length as u32
                            } else if direction == 1 {
                                response.in_data.len() as u32
                            } else {
                                0
                            };
                            frame.extend_from_slice(&actual.to_be_bytes());
                            frame.extend_from_slice(&start_frame.to_be_bytes());
                            frame.extend_from_slice(
                                &(response.iso_packets.len() as i32).to_be_bytes(),
                            );
                            frame.extend_from_slice(&0i32.to_be_bytes());
                            frame.extend_from_slice(&[0u8; 8]);
                            if direction == 1 {
                                let take = (actual as usize).min(response.in_data.len());
                                frame.extend_from_slice(&response.in_data[..take]);
                            }
                            for (offset, length, actual_length, status) in &response.iso_packets {
                                frame.extend_from_slice(&offset.to_be_bytes());
                                frame.extend_from_slice(&length.to_be_bytes());
                                frame.extend_from_slice(&actual_length.to_be_bytes());
                                frame.extend_from_slice(&status.to_be_bytes());
                            }
                        }
                        Err(_) => {
                            // -ENODEV
                            frame.extend_from_slice(&(-19i32).to_be_bytes());
                            frame.extend_from_slice(&0u32.to_be_bytes());
                            frame.extend_from_slice(&start_frame.to_be_bytes());
                            frame.extend_from_slice(&0i32.to_be_bytes());
                            frame.extend_from_slice(&0i32.to_be_bytes());
                            frame.extend_from_slice(&[0u8; 8]);
                        }
                    }
                    let _ = ret_tx.send(frame).await;
                });
            }
            2 => {
                // CMD_UNLINK
                let seqnum_to_unlink = u32_at(20);
                let endpoint = inflight.lock().unwrap().remove(&seqnum_to_unlink);
                let status: i32 = match endpoint {
                    Some(endpoint) => {
                        device.abort_endpoint(endpoint);
                        -104 // -ECONNRESET
                    }
                    None => 0,
                };
                let mut frame = Vec::with_capacity(48);
                frame.extend_from_slice(&4u32.to_be_bytes()); // RET_UNLINK
                frame.extend_from_slice(&seqnum.to_be_bytes());
                frame.extend_from_slice(&0u32.to_be_bytes());
                frame.extend_from_slice(&0u32.to_be_bytes());
                frame.extend_from_slice(&0u32.to_be_bytes());
                frame.extend_from_slice(&status.to_be_bytes());
                frame.extend_from_slice(&[0u8; 24]);
                if ret_tx.send(frame).await.is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    device.attached.store(false, Ordering::Relaxed);
    drop(ret_tx);
    writer.abort();
}

/// Enumerate /sys/bus/usb/devices (Linux default provider).
pub(crate) fn usbip_enumerate_sysfs(matches: &[option::UsbipDeviceMatch]) -> Vec<UsbDeviceInfo> {
    let mut devices = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return devices;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // Device dirs look like "1-2" or "1-2.3"; interfaces
        // contain ':' and roots are "usb1".
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let dir = entry.path();
        let read = |file: &str| {
            std::fs::read_to_string(dir.join(file))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let vendor_id = u16::from_str_radix(&read("idVendor"), 16).unwrap_or(0);
        let product_id = u16::from_str_radix(&read("idProduct"), 16).unwrap_or(0);
        if vendor_id == 0 && product_id == 0 {
            continue;
        }
        let serial = read("serial");
        if !matches.is_empty()
            && !matches.iter().any(|m| {
                (m.bus_id.is_empty() || m.bus_id == name)
                    && (m.vendor_id == 0 || m.vendor_id == vendor_id)
                    && (m.product_id == 0 || m.product_id == product_id)
                    && (m.serial.is_empty() || m.serial == serial)
            })
        {
            continue;
        }
        let speed_mbps: f64 = read("speed").parse().unwrap_or(0.0);
        // sing-usbip speed enum: low1 full2 high3 wireless4 super5 superPlus6
        let speed = if speed_mbps >= 10000.0 {
            6
        } else if speed_mbps >= 5000.0 {
            5
        } else if speed_mbps >= 480.0 {
            3
        } else if speed_mbps >= 12.0 {
            2
        } else if speed_mbps > 0.0 {
            1
        } else {
            0
        };
        devices.push(UsbDeviceInfo {
            path: format!("/sys/bus/usb/devices/{name}"),
            bus_id: name,
            bus_num: read("busnum").parse().unwrap_or(0),
            dev_num: read("devnum").parse().unwrap_or(0),
            speed,
            vendor_id,
            product_id,
            bcd_device: u16::from_str_radix(&read("bcdDevice"), 16).unwrap_or(0),
            device_class: u8::from_str_radix(&read("bDeviceClass"), 16).unwrap_or(0),
            device_sub_class: u8::from_str_radix(&read("bDeviceSubClass"), 16).unwrap_or(0),
            device_protocol: u8::from_str_radix(&read("bDeviceProtocol"), 16).unwrap_or(0),
            configuration_value: read("bConfigurationValue").parse().unwrap_or(0),
            num_configurations: read("bNumConfigurations").parse().unwrap_or(0),
            interfaces: Vec::new(),
        });
    }
    devices.sort_by(|a, b| a.bus_id.cmp(&b.bus_id));
    devices
}

pub(crate) async fn handle_usbip_server(
    engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    tag: String,
    provider: String,
    matches: Vec<option::UsbipDeviceMatch>,
) {
    let mut header = [0u8; 8];
    if stream.read_exact(&mut header).await.is_err() {
        return;
    }
    let version = u16::from_be_bytes(header[..2].try_into().unwrap());
    let code = u16::from_be_bytes(header[2..4].try_into().unwrap());
    if version != USBIP_VERSION {
        return;
    }
    match code {
        USBIP_OP_REQ_DEVLIST => {
            let devices = if provider == "dynamic" {
                usbip_dynamic_host(&engine, &tag)
                    .list()
                    .iter()
                    .map(|device| device.info.clone())
                    .collect()
            } else {
                usbip_enumerate_sysfs(&matches)
            };
            let mut out = usbip_header(USBIP_OP_REP_DEVLIST, 0).to_vec();
            out.extend_from_slice(&(devices.len() as u32).to_be_bytes());
            for device in &devices {
                out.extend_from_slice(&usbip_encode_device(device));
                for (class, sub_class, protocol) in &device.interfaces {
                    out.extend_from_slice(&[*class, *sub_class, *protocol, 0]);
                }
            }
            let _ = stream.write_all(&out).await;
            let _ = stream.flush().await;
        }
        USBIP_OP_REQ_IMPORT => {
            let mut bus_id_buf = [0u8; 32];
            if stream.read_exact(&mut bus_id_buf).await.is_err() {
                return;
            }
            let end = bus_id_buf.iter().position(|b| *b == 0).unwrap_or(32);
            let bus_id = String::from_utf8_lossy(&bus_id_buf[..end]).into_owned();
            if provider == "dynamic" {
                match usbip_dynamic_host(&engine, &tag).get(&bus_id) {
                    Some(device) => {
                        let mut out = usbip_header(USBIP_OP_REP_IMPORT, 0).to_vec();
                        out.extend_from_slice(&usbip_encode_device(&device.info));
                        if stream.write_all(&out).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        usbip_forward_urbs(engine, stream, device).await;
                        return;
                    }
                    None => {
                        // OpStatusDeviceError = 3.
                        let out = usbip_header(USBIP_OP_REP_IMPORT, 3);
                        let _ = stream.write_all(&out).await;
                        let _ = stream.flush().await;
                        return;
                    }
                }
            }
            // Default provider: URB forwarding to a real sysfs
            // device (usbfs) is not ported.
            engine.log_tagged(
                LogLevel::Warn, &common::instance_log_tag("service", "usbip-server", &tag),
                format!(
                    "usbip-server: import {bus_id} rejected, default-provider URB forwarding unimplemented"
                ),
            );
            // OpStatusDeviceError = 3.
            let out = usbip_header(USBIP_OP_REP_IMPORT, 3);
            let _ = stream.write_all(&out).await;
            let _ = stream.flush().await;
        }
        _ => {}
    }
}

pub(crate) async fn start_usbip_server(
    engine: &Arc<ServiceManager>,
    service: &option::Service,
) -> Result<(), CoreError> {
    let provider = service.usbip_provider.clone();
    let matches = service.usbip_devices.clone();
    let tag = service.tag.clone();
    if provider == "dynamic" {
        usbip_dynamic_host(engine, &tag);
    }
    serve_tcp(engine, service, &[], move |engine, stream, _| {
        let provider = provider.clone();
        let matches = matches.clone();
        let tag = tag.clone();
        async move {
            handle_usbip_server(engine, stream, tag, provider, matches).await;
        }
    })
    .await?;
    Ok(())
}

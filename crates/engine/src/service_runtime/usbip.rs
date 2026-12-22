// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- usbip (`service/usbip`, sing-usbip `protocol.go`) ----

pub(crate) const USBIP_VERSION: u16 = 0x0111;
pub(crate) const USBIP_OP_REQ_DEVLIST: u16 = 0x8005;
pub(crate) const USBIP_OP_REP_DEVLIST: u16 = 0x0005;
pub(crate) const USBIP_OP_REQ_IMPORT: u16 = 0x8003;
pub(crate) const USBIP_OP_REP_IMPORT: u16 = 0x0003;

#[derive(Debug, Clone, Default)]
pub struct UsbDeviceInfo {
    pub path: String,
    pub bus_id: String,
    pub bus_num: u32,
    pub dev_num: u32,
    pub speed: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub device_class: u8,
    pub device_sub_class: u8,
    pub device_protocol: u8,
    pub configuration_value: u8,
    pub num_configurations: u8,
    pub interfaces: Vec<(u8, u8, u8)>,
}

/// DeviceInfoTruncated wire form: 312 bytes, big-endian
/// (sing-usbip protocol.go).
pub(crate) fn usbip_encode_device(device: &UsbDeviceInfo) -> Vec<u8> {
    let mut out = vec![0u8; 312];
    let path = device.path.as_bytes();
    out[..path.len().min(255)].copy_from_slice(&path[..path.len().min(255)]);
    let bus_id = device.bus_id.as_bytes();
    out[256..256 + bus_id.len().min(31)].copy_from_slice(&bus_id[..bus_id.len().min(31)]);
    out[288..292].copy_from_slice(&device.bus_num.to_be_bytes());
    out[292..296].copy_from_slice(&device.dev_num.to_be_bytes());
    out[296..300].copy_from_slice(&device.speed.to_be_bytes());
    out[300..302].copy_from_slice(&device.vendor_id.to_be_bytes());
    out[302..304].copy_from_slice(&device.product_id.to_be_bytes());
    out[304..306].copy_from_slice(&device.bcd_device.to_be_bytes());
    out[306] = device.device_class;
    out[307] = device.device_sub_class;
    out[308] = device.device_protocol;
    out[309] = device.configuration_value;
    out[310] = device.num_configurations;
    out[311] = device.interfaces.len() as u8;
    out
}

pub(crate) fn usbip_decode_device(data: &[u8]) -> Option<UsbDeviceInfo> {
    if data.len() < 312 {
        return None;
    }
    let cstr = |slice: &[u8]| {
        let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).into_owned()
    };
    Some(UsbDeviceInfo {
        path: cstr(&data[..256]),
        bus_id: cstr(&data[256..288]),
        bus_num: u32::from_be_bytes(data[288..292].try_into().unwrap()),
        dev_num: u32::from_be_bytes(data[292..296].try_into().unwrap()),
        speed: u32::from_be_bytes(data[296..300].try_into().unwrap()),
        vendor_id: u16::from_be_bytes(data[300..302].try_into().unwrap()),
        product_id: u16::from_be_bytes(data[302..304].try_into().unwrap()),
        bcd_device: u16::from_be_bytes(data[304..306].try_into().unwrap()),
        device_class: data[306],
        device_sub_class: data[307],
        device_protocol: data[308],
        configuration_value: data[309],
        num_configurations: data[310],
        interfaces: Vec::new(),
    })
}

pub(crate) fn usbip_header(code: u16, status: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..2].copy_from_slice(&USBIP_VERSION.to_be_bytes());
    out[2..4].copy_from_slice(&code.to_be_bytes());
    out[4..8].copy_from_slice(&status.to_be_bytes());
    out
}

// Dynamic usbip host (`sing-usbip` DynamicHost +
// daemon/started_service_usbip.go): devices provided over
// the api ProvideUSBDevices bidi stream are shared by the
// usbip-server service; import forwards USB/IP URBs to the
// provider and returns its responses.

pub struct UsbUrbResponse {
    pub status: i32,
    pub actual_length: i32,
    pub in_data: Vec<u8>,
    pub iso_packets: Vec<(i32, i32, i32, i32)>,
}

pub struct UsbipProvidedDevice {
    pub device_id: String,
    pub info: UsbDeviceInfo,
    pub serial: String,
    pub product: String,
    pub attached: AtomicBool,
    pub(crate) closed: AtomicBool,
    pub(crate) seq: AtomicU64,
    pub(crate) pending: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<UsbUrbResponse>>>,
    pub(crate) send: tokio::sync::mpsc::Sender<Vec<u8>>,
}

impl UsbipProvidedDevice {
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.pending.lock().unwrap().clear();
    }

    pub(crate) fn deliver(&self, seq: u64, response: UsbUrbResponse) {
        if let Some(sender) = self.pending.lock().unwrap().remove(&seq) {
            let _ = sender.send(response);
        }
    }

    /// usbProvidedDevice.Submit: forward one URB to the
    /// provider, await its response (no timeout upstream;
    /// the import connection task owns cancellation).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn submit(
        &self,
        endpoint: u8,
        transfer_flags: u32,
        setup: [u8; 8],
        transfer_buffer_length: u32,
        out_data: Vec<u8>,
        number_of_packets: i32,
        start_frame: i32,
        interval: i32,
        iso_packets: Vec<(i32, i32, i32, i32)>,
    ) -> Result<UsbUrbResponse, String> {
        use proto_wire as pw;
        if self.closed.load(Ordering::Relaxed) {
            return Err("device detached".into());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(seq, sender);
        let direction_in = endpoint & 0x80 != 0;
        let mut request = Vec::new();
        pw::string(&mut request, 1, &self.device_id);
        pw::uint64(&mut request, 2, seq);
        pw::uint64(&mut request, 3, u64::from(endpoint));
        if direction_in {
            pw::boolean(&mut request, 4, true);
        }
        if transfer_flags != 0 {
            pw::uint64(&mut request, 5, u64::from(transfer_flags));
        }
        pw::bytes(&mut request, 6, &setup);
        if transfer_buffer_length != 0 {
            pw::uint64(&mut request, 7, u64::from(transfer_buffer_length));
        }
        if !direction_in && !out_data.is_empty() {
            pw::bytes(&mut request, 8, &out_data);
        }
        if number_of_packets != 0 {
            pw::int32(&mut request, 9, number_of_packets);
        }
        if start_frame != 0 {
            pw::int32(&mut request, 10, start_frame);
        }
        if interval != 0 {
            pw::int32(&mut request, 11, interval);
        }
        for (offset, length, actual_length, status) in &iso_packets {
            let mut packet = Vec::new();
            pw::int32(&mut packet, 1, *offset);
            pw::int32(&mut packet, 2, *length);
            pw::int32(&mut packet, 3, *actual_length);
            pw::int32(&mut packet, 4, *status);
            pw::message(&mut request, 12, &packet);
        }
        let mut message = Vec::new();
        pw::message(&mut message, 2, &request);
        if self.send.send(message).await.is_err() {
            self.pending.lock().unwrap().remove(&seq);
            return Err("provider stream closed".into());
        }
        match receiver.await {
            Ok(response) => Ok(response),
            Err(_) => Err("device detached".into()),
        }
    }

    pub(crate) fn abort_endpoint(&self, endpoint: u8) {
        use proto_wire as pw;
        let mut abort = Vec::new();
        pw::string(&mut abort, 1, &self.device_id);
        pw::uint64(&mut abort, 2, u64::from(endpoint));
        let mut message = Vec::new();
        pw::message(&mut message, 3, &abort);
        let _ = self.send.try_send(message);
    }
}

#[derive(Default)]
pub struct UsbipDynamicHost {
    pub(crate) devices: Mutex<HashMap<String, Arc<UsbipProvidedDevice>>>,
}

impl UsbipDynamicHost {
    pub(crate) fn add(&self, device: Arc<UsbipProvidedDevice>) -> Option<Arc<UsbipProvidedDevice>> {
        self.devices
            .lock()
            .unwrap()
            .insert(device.info.bus_id.clone(), device)
    }

    pub(crate) fn remove(&self, bus_id: &str) {
        if let Some(device) = self.devices.lock().unwrap().remove(bus_id) {
            device.close();
        }
    }

    pub(crate) fn get(&self, bus_id: &str) -> Option<Arc<UsbipProvidedDevice>> {
        self.devices.lock().unwrap().get(bus_id).cloned()
    }

    pub(crate) fn list(&self) -> Vec<Arc<UsbipProvidedDevice>> {
        let mut devices: Vec<_> = self.devices.lock().unwrap().values().cloned().collect();
        devices.sort_by(|a, b| a.info.bus_id.cmp(&b.info.bus_id));
        devices
    }
}

pub(crate) fn usbip_dynamic_host(engine: &Engine, tag: &str) -> Arc<UsbipDynamicHost> {
    engine
        .service
        .usbip_dynamic
        .lock()
        .unwrap()
        .entry(tag.to_string())
        .or_insert_with(|| Arc::new(UsbipDynamicHost::default()))
        .clone()
}

/// Parse one USBProviderMessage; returns (kind, payload).
pub(crate) fn proto_submessage(request: &[u8], wanted: u32) -> Option<Vec<u8>> {
    let mut reader = proto_wire::Reader::new(request);
    while let Some((field, _, value)) = reader.next_field() {
        if field == wanted {
            if let proto_wire::FieldValue::Bytes(bytes) = value {
                return Some(bytes.to_vec());
            }
        }
    }
    None
}

pub(crate) fn proto_all_submessages(request: &[u8], wanted: u32) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut reader = proto_wire::Reader::new(request);
    while let Some((field, _, value)) = reader.next_field() {
        if field == wanted {
            if let proto_wire::FieldValue::Bytes(bytes) = value {
                out.push(bytes.to_vec());
            }
        }
    }
    out
}

pub(crate) fn proto_varint(request: &[u8], wanted: u32) -> u64 {
    proto_wire::Reader::new(request)
        .varint_field(wanted)
        .unwrap_or(0)
}

pub(crate) fn proto_bytes(request: &[u8], wanted: u32) -> Vec<u8> {
    proto_submessage(request, wanted).unwrap_or_default()
}

/// daemon ProvideUSBDevices bidi stream.
pub(crate) async fn api_provide_usb_devices(
    engine: Arc<Engine>,
    mut client_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> (i32, String) {
    use proto_wire as pw;
    // device_id -> (server_tag, bus_id, device)
    let mut devices: HashMap<String, (String, String, Arc<UsbipProvidedDevice>)> = HashMap::new();
    while let Some(message) = client_rx.recv().await {
        if let Some(attach) = proto_submessage(&message, 1) {
            let server_tag = pw::Reader::new(&attach).string_field(1).unwrap_or_default();
            let descriptor = proto_submessage(&attach, 2);
            let device_id = descriptor
                .as_deref()
                .and_then(|d| pw::Reader::new(d).string_field(1))
                .unwrap_or_default();
            let result = (|| -> Result<Arc<UsbipProvidedDevice>, String> {
                let service = engine
                    .options
                    .services
                    .iter()
                    .find(|s| s.tag == server_tag)
                    .ok_or_else(|| format!("usbip-server not found: {server_tag}"))?;
                if service.service_type != "usbip-server" || service.usbip_provider != "dynamic" {
                    return Err(format!(
                        "service {server_tag} is not a dynamic usbip-server"
                    ));
                }
                let descriptor = descriptor
                    .clone()
                    .ok_or_else(|| "missing device descriptor".to_string())?;
                let mut interfaces = Vec::new();
                for interface in proto_all_submessages(&descriptor, 13) {
                    interfaces.push((
                        proto_varint(&interface, 1) as u8,
                        proto_varint(&interface, 2) as u8,
                        proto_varint(&interface, 3) as u8,
                    ));
                }
                let info = UsbDeviceInfo {
                    path: String::new(),
                    bus_id: device_id.clone(),
                    bus_num: proto_varint(&descriptor, 2) as u32,
                    dev_num: proto_varint(&descriptor, 3) as u32,
                    speed: proto_varint(&descriptor, 4) as u32,
                    vendor_id: proto_varint(&descriptor, 5) as u16,
                    product_id: proto_varint(&descriptor, 6) as u16,
                    bcd_device: proto_varint(&descriptor, 7) as u16,
                    device_class: proto_varint(&descriptor, 8) as u8,
                    device_sub_class: proto_varint(&descriptor, 9) as u8,
                    device_protocol: proto_varint(&descriptor, 10) as u8,
                    configuration_value: proto_varint(&descriptor, 11) as u8,
                    num_configurations: proto_varint(&descriptor, 12) as u8,
                    interfaces,
                };
                Ok(Arc::new(UsbipProvidedDevice {
                    device_id: device_id.clone(),
                    info,
                    serial: pw::Reader::new(&descriptor)
                        .string_field(14)
                        .unwrap_or_default(),
                    product: pw::Reader::new(&descriptor)
                        .string_field(15)
                        .unwrap_or_default(),
                    attached: AtomicBool::new(false),
                    closed: AtomicBool::new(false),
                    seq: AtomicU64::new(0),
                    pending: Mutex::new(HashMap::new()),
                    send: tx.clone(),
                }))
            })();
            match result {
                Ok(device) => {
                    let bus_id = device.info.bus_id.clone();
                    let host = usbip_dynamic_host(&engine, &server_tag);
                    if let Some(previous) = host.add(device.clone()) {
                        previous.close();
                    }
                    if let Some((_, _, previous)) = devices.insert(
                        device_id.clone(),
                        (server_tag.clone(), bus_id.clone(), device),
                    ) {
                        previous.close();
                    }
                    let mut ready = Vec::new();
                    pw::string(&mut ready, 1, &device_id);
                    pw::string(&mut ready, 2, &bus_id);
                    let mut out = Vec::new();
                    pw::message(&mut out, 1, &ready);
                    if tx.send(out).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let mut usb_error = Vec::new();
                    pw::string(&mut usb_error, 1, &device_id);
                    pw::string(&mut usb_error, 2, &error);
                    let mut out = Vec::new();
                    pw::message(&mut out, 4, &usb_error);
                    if tx.send(out).await.is_err() {
                        break;
                    }
                }
            }
        } else if let Some(detach) = proto_submessage(&message, 2) {
            let device_id = pw::Reader::new(&detach).string_field(1).unwrap_or_default();
            if let Some((server_tag, bus_id, device)) = devices.remove(&device_id) {
                usbip_dynamic_host(&engine, &server_tag).remove(&bus_id);
                device.close();
            }
        } else if let Some(response) = proto_submessage(&message, 3) {
            let device_id = pw::Reader::new(&response)
                .string_field(1)
                .unwrap_or_default();
            if let Some((_, _, device)) = devices.get(&device_id) {
                let mut iso_packets = Vec::new();
                for packet in proto_all_submessages(&response, 6) {
                    iso_packets.push((
                        proto_varint(&packet, 1) as i32,
                        proto_varint(&packet, 2) as i32,
                        proto_varint(&packet, 3) as i32,
                        proto_varint(&packet, 4) as i32,
                    ));
                }
                device.deliver(
                    proto_varint(&response, 2),
                    UsbUrbResponse {
                        status: proto_varint(&response, 3) as i32,
                        actual_length: proto_varint(&response, 4) as i32,
                        in_data: proto_bytes(&response, 5),
                        iso_packets,
                    },
                );
            }
        }
    }
    for (server_tag, bus_id, device) in devices.values() {
        usbip_dynamic_host(&engine, server_tag).remove(bus_id);
        device.close();
    }
    (GRPC_OK, String::new())
}

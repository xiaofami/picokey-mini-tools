//! 只读 Flash 文件系统解析（data/rom 池链表）。

use std::collections::BTreeMap;

use crate::constants::{
    EXTENDED_LENGTH, FID_MAX, FID_MIN, FID_RECORD_EXTENDED_HEADER_SIZE, FID_RECORD_HEADER_SIZE,
    FLASH_BASE, FLASH_DATA_HEADER_SIZE, FLASH_PERMANENT_REGION,
};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum FlashFsError {
    #[error("Flash 镜像为空")]
    Empty,
    #[error("Flash 镜像边界无效: size={0}")]
    InvalidBounds(usize),
    #[error("Flash 记录格式错误: {0}")]
    Format(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlashRecord {
    pub addr: u32,
    pub next_ptr: u32,
    pub prev_ptr: u32,
    pub fid: u16,
    pub payload: Vec<u8>,
    pub extended: bool,
    pub region: &'static str,
    pub orphan: bool,
}

#[derive(Debug, Clone)]
pub struct FlashImage {
    data: Vec<u8>,
    base: u32,
    size: usize,
    pub end_flash: u32,
    pub end_rom_pool: u32,
    pub start_rom_pool: u32,
    pub end_data_pool: u32,
    pub start_data_pool: u32,
    records: Vec<FlashRecord>,
    orphan_records: Vec<FlashRecord>,
    by_fid: BTreeMap<u16, FlashRecord>,
    pub warnings: Vec<String>,
    pub chain_errors: BTreeMap<String, String>,
}

impl FlashImage {
    pub fn parse(data: &[u8]) -> Result<Self, FlashFsError> {
        Self::parse_with_base(data, FLASH_BASE)
    }

    pub fn parse_with_base(data: &[u8], base: u32) -> Result<Self, FlashFsError> {
        if data.is_empty() {
            return Err(FlashFsError::Empty);
        }
        let size = data.len();
        let end_flash = base + size as u32;
        let end_rom_pool = end_flash - FLASH_DATA_HEADER_SIZE as u32 - 4;
        let start_rom_pool = end_rom_pool - FLASH_PERMANENT_REGION as u32;
        let end_data_pool = start_rom_pool - FLASH_DATA_HEADER_SIZE as u32;
        let start_data_pool = base + (size as u32 / 2);

        let ok = base <= start_data_pool
            && start_data_pool < end_data_pool
            && end_data_pool < start_rom_pool
            && start_rom_pool < end_rom_pool
            && end_rom_pool + FLASH_DATA_HEADER_SIZE as u32 <= end_flash;
        if !ok {
            return Err(FlashFsError::InvalidBounds(size));
        }

        let mut image = Self {
            data: data.to_vec(),
            base,
            size,
            end_flash,
            end_rom_pool,
            start_rom_pool,
            end_data_pool,
            start_data_pool,
            records: Vec::new(),
            orphan_records: Vec::new(),
            by_fid: BTreeMap::new(),
            warnings: Vec::new(),
            chain_errors: BTreeMap::new(),
        };

        let specs = [
            ("rom", image.end_rom_pool, image.start_rom_pool),
            ("data", image.end_data_pool, image.start_data_pool),
        ];
        for (region, sentinel, start) in specs {
            let (chain, err) = image.read_chain(region, sentinel, start, sentinel);
            if let Some(e) = err {
                image.chain_errors.insert(region.to_string(), e.clone());
                image.warnings.push(format!("{region} 池链表损坏: {e}"));
            }
            let had_chain = !chain.is_empty();
            image.records.extend(chain);
            if image.chain_errors.contains_key(region) || !had_chain {
                let recovered = image.scan_orphans(region, sentinel, start, sentinel);
                let known: std::collections::BTreeSet<u32> =
                    image.records.iter().map(|r| r.addr).collect();
                let mut added = 0usize;
                for r in recovered {
                    if !known.contains(&r.addr) {
                        image.orphan_records.push(r);
                        added += 1;
                    }
                }
                if added > 0 {
                    image.warnings.push(format!(
                        "{region} 池发现 {added} 条 orphan 记录（已用于恢复，未覆盖有效链表）"
                    ));
                }
            }
        }

        // first-in-chain wins (records were appended in region order rom then data)
        for rec in image.records.iter().chain(image.orphan_records.iter()) {
            image.by_fid.entry(rec.fid).or_insert_with(|| rec.clone());
        }

        Ok(image)
    }

    pub fn records(&self) -> &[FlashRecord] {
        &self.records
    }
    pub fn orphan_records(&self) -> &[FlashRecord] {
        &self.orphan_records
    }
    pub fn all_records(&self) -> impl Iterator<Item = &FlashRecord> {
        self.records.iter().chain(self.orphan_records.iter())
    }
    pub fn get_record(&self, fid: u16) -> Option<&FlashRecord> {
        self.by_fid.get(&fid)
    }
    pub fn get_file(&self, fid: u16) -> Option<&[u8]> {
        self.get_record(fid).map(|r| r.payload.as_slice())
    }

    fn off(&self, addr: u32) -> Result<usize, FlashFsError> {
        if addr < self.base {
            return Err(FlashFsError::Format(format!("地址 0x{addr:x} 低于基址")));
        }
        let off = (addr - self.base) as usize;
        if off > self.size {
            return Err(FlashFsError::Format(format!("地址 0x{addr:x} 越界")));
        }
        Ok(off)
    }
    fn read_u16(&self, addr: u32) -> Result<u16, FlashFsError> {
        let off = self.off(addr)?;
        if off + 2 > self.size {
            return Err(FlashFsError::Format(format!("u16 越界: 0x{addr:x}")));
        }
        Ok(u16::from_le_bytes([self.data[off], self.data[off + 1]]))
    }
    fn read_u32(&self, addr: u32) -> Result<u32, FlashFsError> {
        let off = self.off(addr)?;
        if off + 4 > self.size {
            return Err(FlashFsError::Format(format!("u32 越界: 0x{addr:x}")));
        }
        Ok(u32::from_le_bytes([
            self.data[off],
            self.data[off + 1],
            self.data[off + 2],
            self.data[off + 3],
        ]))
    }

    fn parse_record_at(
        &self,
        addr: u32,
        region: &'static str,
        end: u32,
        start: u32,
        sentinel: u32,
        orphan: bool,
    ) -> Result<FlashRecord, FlashFsError> {
        if addr < start || addr > end {
            return Err(FlashFsError::Format(format!(
                "记录地址 0x{addr:x} 超出 {region} 池范围"
            )));
        }
        let available = (end - addr) as usize;
        if available < FID_RECORD_HEADER_SIZE {
            return Err(FlashFsError::Format(format!("记录 0x{addr:x} 头部越界")));
        }
        let next_ptr = self.read_u32(addr)?;
        let prev_ptr = self.read_u32(addr + 4)?;
        let fid = self.read_u16(addr + 8)?;
        let stored_len = self.read_u16(addr + 10)?;
        let (payload_len, header_size, extended) = if stored_len == EXTENDED_LENGTH {
            if available < FID_RECORD_EXTENDED_HEADER_SIZE {
                return Err(FlashFsError::Format(format!(
                    "记录 0x{addr:x} 扩展长度越界"
                )));
            }
            let len32 = self.read_u32(addr + 12)? as usize;
            (len32, FID_RECORD_EXTENDED_HEADER_SIZE, true)
        } else {
            (stored_len as usize, FID_RECORD_HEADER_SIZE, false)
        };
        let fid_u32 = fid as u32;
        if !(FID_MIN..=FID_MAX).contains(&fid_u32) {
            return Err(FlashFsError::Format(format!(
                "记录 0x{addr:x} 的 FID 无效: 0x{fid:04x}"
            )));
        }
        if header_size > available || payload_len > available - header_size {
            return Err(FlashFsError::Format(format!(
                "记录 0x{addr:x} 长度越界: len={payload_len}"
            )));
        }
        if next_ptr != 0 && !(start <= next_ptr && next_ptr < addr) {
            return Err(FlashFsError::Format(format!(
                "记录 0x{addr:x} 的 next=0x{next_ptr:x} 未指向更低地址"
            )));
        }
        if prev_ptr != sentinel && !(addr < prev_ptr && prev_ptr <= end) {
            return Err(FlashFsError::Format(format!(
                "记录 0x{addr:x} 的 prev=0x{prev_ptr:x} 未指向更高地址/哨兵"
            )));
        }
        let payload_off = self.off(addr + header_size as u32)?;
        let payload = self.data[payload_off..payload_off + payload_len].to_vec();
        Ok(FlashRecord {
            addr,
            next_ptr,
            prev_ptr,
            fid,
            payload,
            extended,
            region,
            orphan,
        })
    }

    fn read_chain(
        &self,
        region: &'static str,
        sentinel: u32,
        start: u32,
        end: u32,
    ) -> (Vec<FlashRecord>, Option<String>) {
        let mut out = Vec::new();
        let head = match self.read_u32(sentinel) {
            Ok(v) => v,
            Err(e) => return (out, Some(e.to_string())),
        };
        if head == 0 {
            return (out, None);
        }
        let mut current = head;
        let mut expected_prev = sentinel;
        let mut seen = std::collections::BTreeSet::new();
        while current != 0 {
            if !seen.insert(current) {
                return (out, Some(format!("检测到环: 0x{current:x}")));
            }
            let rec = match self.parse_record_at(current, region, end, start, sentinel, false) {
                Ok(r) => r,
                Err(e) => return (out, Some(e.to_string())),
            };
            if rec.prev_ptr != expected_prev {
                return (
                    out,
                    Some(format!(
                        "记录 0x{current:x} 的 prev=0x{:x} 与期望 0x{expected_prev:x} 不一致",
                        rec.prev_ptr
                    )),
                );
            }
            expected_prev = current;
            let next = rec.next_ptr;
            out.push(rec);
            current = next;
        }
        (out, None)
    }

    fn scan_orphans(
        &self,
        region: &'static str,
        sentinel: u32,
        start: u32,
        end: u32,
    ) -> Vec<FlashRecord> {
        let mut found = Vec::new();
        if end <= start || ((end - start) as usize) < FID_RECORD_HEADER_SIZE {
            return found;
        }
        // 与 Python 参考一致：逐字节扫描（真实记录地址不一定 4 字节对齐），
        // 并校验 next/prev 双向指针一致性，避免把随机数据误判为记录。
        let last = end - FID_RECORD_HEADER_SIZE as u32;
        let mut addr = start;
        while addr <= last {
            let prev_ptr = match self.read_u32(addr + 4) {
                Ok(v) => v,
                Err(_) => {
                    addr += 1;
                    continue;
                }
            };
            if prev_ptr != sentinel && !(addr < prev_ptr && prev_ptr <= end) {
                addr += 1;
                continue;
            }
            let next_ptr = self.read_u32(addr).expect("同一地址已确认可读");
            if next_ptr != 0 && !(start <= next_ptr && next_ptr < addr) {
                addr += 1;
                continue;
            }
            let fid = self.read_u16(addr + 8).expect("同一地址已确认可读");
            if fid as u32 == FID_MIN - 1 || fid as u32 == FID_MAX + 1 {
                addr += 1;
                continue;
            }
            if let Ok(rec) = self.parse_record_at(addr, region, end, start, sentinel, true) {
                // next/prev 双向一致性校验
                let next_ok = next_ptr == 0
                    || self
                        .read_u32(next_ptr + 4)
                        .map(|v| v == addr)
                        .unwrap_or(false);
                let prev_ok = prev_ptr == sentinel
                    || self.read_u32(prev_ptr).map(|v| v == addr).unwrap_or(false);
                if next_ok && prev_ok {
                    found.push(rec);
                }
            }
            addr += 1;
        }
        // 地址越高越接近哨兵/越新，优先保留。
        found.sort_by_key(|r| std::cmp::Reverse(r.addr));
        found
    }
}

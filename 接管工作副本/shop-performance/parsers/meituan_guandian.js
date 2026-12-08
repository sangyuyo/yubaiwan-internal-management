// 美团管家「综合营业统计」报表解析器 v1
// 模板识别：表头第3行含"门店名称"，第4行含"美团外卖/淘宝闪购/京东秒送"渠道分组
// 产出：按营业日、门店和渠道的结构化数据
const XLSX = require('xlsx');

// 门店名称 → 系统门店编码 映射表（含变体/历史名）
// 规则：优先精确匹配括号内门店名；可扩展别名
const STORE_NAME_MAP = [
  { names: ['大悦城店'], code: 'dyz' },
  { names: ['日坛店', '朝阳门店'], code: 'rt' },   // 美团管家后台名=朝阳门店，实际=日坛店
  { names: ['金盏店'], code: 'jz' },
  { names: ['望京店'], code: 'wj' },               // 历史名"麻辣香锅"，已改后台名
];

// 渠道定义：渠道名 → { startCol(0基索引), metrics[11项] }
const CHANNEL_DEFS = [
  { key: 'dine_in',     name: '店内销售' },
  { key: 'meituan',     name: '美团外卖' },
  { key: 'taobao_flash', name: '淘宝闪购' },
  { key: 'jd',          name: '京东秒送' },
];
const CHANNEL_METRICS = [
  'turnover',    // 营业额(元)
  'income',      // 营业收入(元)
  'discount',    // 优惠金额(元)
  'orders',      // 订单量
  'avg_pre',     // 折前单均(元)
  'avg_post',    // 折后单均(元)
  'discount_rate', // 优惠占比
  'arrival_rate',  // 到手率
  'order_share',   // 占总订单量
  'ppp_pre',     // 折前人均(元)
  'ppp_post',    // 折后人均(元)
];

// 营业收入构成（结账方式维度）：微信扫码=堂食扫码；团购=美团/大众点评团购核销；外卖三平台
// 验证关系：全店营业收入(C9) = 微信 + 团购 + 美团 + 淘闪 + 京东（营业收入构成小计 C70）
//          店内销售 income = 微信扫码 + 团购核销

// 数字清洗："6,593.86"→6593.86；"29.27%"→0.2927；"--"/空→0
function num(v) {
  if (v == null || v === '') return 0;
  const s = String(v).replace(/,/g, '').replace(/[￥¥\s]/g, '');
  if (s === '--' || s === '-' || s === '合计') return 0;
  if (s.endsWith('%')) return Math.round(parseFloat(s.slice(0, -1)) * 1000) / 100000; // 百分比→小数
  const n = parseFloat(s);
  return isNaN(n) ? 0 : n;
}

function matchStore(storeName) {
  const m = storeName.match(/（([^）]+)）/);
  const short = m ? m[1].trim() : storeName;
  for (const item of STORE_NAME_MAP) {
    if (item.names.some(n => short.includes(n) || storeName.includes(n))) return item.code;
  }
  return null;
}

function businessDate(value) {
  const match = String(value ?? '').trim().match(/^(\d{4})([/-])(\d{1,2})\2(\d{1,2})$/);
  if (!match) return null;
  const date = `${match[1]}-${match[3].padStart(2, '0')}-${match[4].padStart(2, '0')}`;
  const parsed = new Date(date + 'T00:00:00Z');
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === date ? date : null;
}

function extractPeriod(titleRow) {
  const period = titleRow.join(' ').match(/营业日期【([^】]+)】/)?.[1];
  const dates = period?.match(/^\s*(\d{4}[/-]\d{1,2}[/-]\d{1,2})(?:\s*[-–—~～至]\s*(\d{4}[/-]\d{1,2}[/-]\d{1,2}))?\s*$/);
  if (!dates) return null;
  const start = businessDate(dates[1]);
  const end = businessDate(dates[2] ?? dates[1]);
  return start && end && start <= end ? { start, end } : null;
}

function parseSheet(rows, storesByDate) {
  const h3 = rows[2], h4 = rows[3] || [];

  // 定位每个渠道的起始列（在 h4 中找渠道名）
  const channelStart = {};
  for (const c of CHANNEL_DEFS) {
    const idx = h4.indexOf(c.name);
    if (idx === -1) return `渠道表头缺失（找不到${c.name}）`;
    channelStart[c.key] = idx;
  }

  const period = extractPeriod(rows[1] || []);
  if (!period) return '报表标题中的营业日期无效，请核对源表';
  const dateCol = h3.findIndex(header => ['营业日期', '统计日期', '日期'].includes(header));
  if (dateCol === -1 && period.start !== period.end) {
    return `${period.start} 至 ${period.end} 的报表只有区间合计，缺少各门店的逐日明细。请上传含营业日期列的明细报表，或一次选择多份单日报表。`;
  }
  const storeCol = h3.indexOf('门店名称');
  const cityCol = Math.max(0, h3.indexOf('城市'));
  const turnoverCol = h3.indexOf('营业额(元)');
  const totalColumns = ['营业额(元)', '优惠金额(元)', '营业收入(元)', '到手率', '订单量', '用餐人数']
    .map((header, offset) => {
      const col = h3.indexOf(header);
      return col === -1 ? turnoverCol + offset : col;
    });
  const numeric = value => /^-?(?:\d+\.?\d*|\.\d+)$/.test(String(value ?? '').replace(/[,￥¥\s]/g, ''));

  for (let i = 5; i < rows.length; i++) {
    const r = rows[i];
    const storeName = String(r[storeCol] || '').trim();
    if (!storeName || ['合计', '小计'].includes(storeName) || ['合计', '小计'].includes(r[cityCol])) continue;

    const date = dateCol === -1 ? period.start : businessDate(r[dateCol]);
    if (!date || date < period.start || date > period.end) {
      return `第 ${i + 1} 行（${storeName}）的营业日期为空、无效或超出报表日期范围`;
    }
    if (!storesByDate.has(date)) storesByDate.set(date, []);
    const stores = storesByDate.get(date);

    const storeCode = matchStore(storeName);
    if (!storeCode) {
      stores.push({ store_name: storeName, store_code: null, unmatched: true });
      continue;
    }

    const [turnover, discount, income, arrivalRate, orders, diners] = totalColumns.map(col => r[col]);
    if (!numeric(income)) return `${date} ${storeName}：全店营业收入为空或无效`;
    const channels = {};
    for (const c of CHANNEL_DEFS) {
      const base = channelStart[c.key];
      if (![0, 1, 3].every(offset => numeric(r[base + offset])) || !Number.isInteger(num(r[base + 3])) || num(r[base + 3]) < 0) {
        return `${date} ${storeName}：${c.name}的营业额、收入或单量无效，请核对零营业渠道`;
      }
      const ch = {};
      CHANNEL_METRICS.forEach((m, j) => { ch[m] = num(r[base + j]); });
      channels[c.key] = ch;
    }
    const total = {
      turnover: num(turnover), income: num(income), discount: num(discount),
      arrival_rate: num(arrivalRate), orders: num(orders), diners: num(diners),
    };
    // 营业收入构成（结账方式）：微信扫码 / 团购 / 外卖三平台 / 小计
    // 列定位：以"扫码支付"（h4=R3 分组头）为起点，在指标行 r4=rows[4] 内扫描列头，
    // 兼容新旧两种模板（旧模板无"美团/大众点评支付"列）：
    //   旧模板：64微信 65团购 66美团外卖 67淘闪 68京东 69小计
    //   新模板：64微信 65团购 66美团支付 67美团外卖 68淘闪 69京东 70小计
    const r4 = rows[4] || [];
    const payBase = h4.indexOf('扫码支付');            // 分组起点（R3:64，新旧模板一致）
    const subCol = h4.indexOf('小计', payBase);        // 分组内小计列（旧69/新70）
    let wechatCol = -1, meituanCol = -1, taobaoCol = -1, jdCol = -1;
    for (let j = payBase; j < subCol && j < r4.length; j++) {   // 仅在分组内扫描（64..小计前）
      const hh = String(r4[j]);
      if (hh === '微信') wechatCol = j;
      else if (hh === '美团外卖') meituanCol = j;
      else if (hh === '淘宝闪购') taobaoCol = j;
      else if (hh === '京东秒送') jdCol = j;
    }
    const pay = (payBase >= 0 && subCol > payBase && wechatCol >= 0 && meituanCol >= 0 && taobaoCol >= 0 && jdCol >= 0) ? {
      wechat: num(r[wechatCol]),          // 微信扫码（堂食扫码支付）
      groupon: num(r[payBase + 1]),       // 美团/大众点评团购核销营收（固定为扫码支付+1）
      meituan: num(r[meituanCol]),
      taobao_flash: num(r[taobaoCol]),
      jd: num(r[jdCol]),
      subtotal: num(r[subCol]),           // 营业收入构成小计（旧69/新70）
    } : null;
    // 校验：渠道求和 = 全店营业收入（防止模板变化导致静默错数）
    const chSum = Object.values(channels).reduce((a, c) => a + c.income, 0);
    const incomeDelta = Math.abs(total.income - chSum);
    const payDelta = pay ? Math.abs(total.income - pay.subtotal) : -1;
    stores.push({
      store_code: storeCode, store_name: storeName, total, channels, pay,
      check: { channels_income_sum: chSum, income_delta: incomeDelta, pay_delta: payDelta },
    });
  }

}

function parseGuandian(filePath) {
  const wb = XLSX.readFile(filePath, { dateNF: 'yyyy-mm-dd' });
  const storesByDate = new Map();
  let hasReport = false;
  for (const name of wb.SheetNames) {
    const rows = XLSX.utils.sheet_to_json(wb.Sheets[name], { header: 1, raw: false, defval: '', dateNF: 'yyyy-mm-dd' });
    const headers = rows[2] || [];
    if (!headers.includes('门店名称') || !headers.includes('营业额(元)')) continue;
    hasReport = true;
    const error = parseSheet(rows, storesByDate);
    if (error) return { ok: false, error: wb.SheetNames.length > 1 ? `工作表「${name}」· ${error}` : error };
  }
  if (!hasReport) return { ok: false, error: '不是美团管家综合营业统计模板（缺少表头特征）' };
  if (!storesByDate.size) return { ok: false, error: '报表中没有可导入的门店明细' };

  const reports = [...storesByDate.keys()].sort().map(date => ({ date, stores: storesByDate.get(date) }));
  return { ok: true, reports };
}

module.exports = { parseGuandian, matchStore };

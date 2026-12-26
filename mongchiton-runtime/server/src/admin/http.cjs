// Admin panel: the page at /admin/ and its JSON API at /admin-api/*.
// - Disabled (404) unless ADMIN_TOKEN is set to at least 16 characters, or ADMIN_LOCAL=1.
// - Only loopback clients by default: the site is plain HTTP, so the token must not cross the
//   network. Behind nginx, the client is X-Real-IP. Remote use: SSH tunnel, or ADMIN_REMOTE=1.
// - Requests carry "Authorization: Bearer <ADMIN_TOKEN>"; 10 failures per IP per 15 minutes → 429.
// - ADMIN_LOCAL=1 (run.sh / run.bat): no token. Ignored together with ADMIN_REMOTE=1. Without a
//   secret, the browser is the attack surface, so the Host must be localhost (DNS rebinding).
// - Every API request needs the X-VLCM-Admin header: a cross-site page cannot add it without a
//   CORS preflight, which this server never grants (CSRF).
// Edits run in this process on the live role objects, so they never race the checkpoint writer.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Limiter } = require('../auth/limiter.cjs');
const { hashPassword, validPassword, PASSWORD_MIN, PASSWORD_MAX } = require('../auth/accounts.cjs');
const { requiredExp, MAX_LEVEL } = require('../gameplay/progression.cjs');
const { itemDefinitions } = require('../gameplay/inventory.cjs');
const skills = require('../../data/skills.json');
const mountModels = require('../../data/mount-models.json');
const growth = require('../gameplay/mount-growth.cjs');
const { definitions: titleDefinitions, holders: titleHolders } = require('../gameplay/titles.cjs');
const { loadCatalog: loadAchievementCatalog } = require('../gameplay/achievements.cjs');
const meridianCfg = require('../../data/meridian.json');
const itemBuffRules = require('../gameplay/item-buffs.cjs');
const equipUpgrade = require('../gameplay/equip-upgrade.cjs');
const partyChangeRules = require('../../data/party-change.json');
const { ACTIONS, AdminError, int, TRAINING_STANCES, upgradeItems, kungfuSummary, weaponSummary, POINT_NAMES, HEAD_MIN, HEAD_MAX, GUILD_RANKS, taskDefinitions, gearSets } = require('./actions.cjs');
const { grantable, SKILL_GROUPS } = require('./vip.cjs');

// Every raster asset shipped in the mirrored client, grouped for the master admin's visual gallery.
// Paths are relative to the CDN root and served directly at /cdn/<path>.
const CDN_ROOT = path.join(__dirname, '../../../client/cdn-mct.tepaylink.vn/h5');
const itemAssets = require('../data/items.cjs');
const IMAGE_EXT = /\.(png|jpe?g|gif|webp)$/i;
const IMAGE_GROUPS = [
  ['icon-small', 'Icon item (nhỏ)', 'res/data/ico_jpg/'],
  ['icon-big', 'Icon item (lớn)', 'res/data/ico_big/'],
  ['avatar', 'Ảnh đầu nhân vật', 'v/7c1bebf98598/img/brand/'],
  ['ui', 'Ảnh giao diện / kỹ năng', 'art/program526/skin/'],
  ['mc', 'Ảnh hiệu ứng / công pháp / sự kiện', 'art/res/data/mc/'],
  ['ui-event', 'Ảnh sự kiện / bản đồ', 'art/res/ui/'],
  ['effect', 'Ảnh hiệu ứng cao cấp', 'art/res/data/higheffect/'],
  ['other', 'Ảnh khác', ''],
];
function loadImages() {
  const groups = Object.fromEntries(IMAGE_GROUPS.map(([k]) => [k, []]));
  const all = [];
  function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (IMAGE_EXT.test(e.name)) {
        const rel = path.relative(CDN_ROOT, full).split(path.sep).join('/');
        const g = IMAGE_GROUPS.find(([, , prefix]) => prefix && rel.startsWith(prefix));
        const key = g ? g[0] : 'other';
        const row = { path: rel, url: '/cdn/' + rel, size: e.isFile() ? fs.statSync(full).size : 0, group: key };
        groups[key].push(row); all.push(row);
      }
    }
  }
  walk(CDN_ROOT);
  for (const rows of Object.values(groups)) rows.sort((a, b) => a.path.localeCompare(b.path, 'vi'));
  return { total: all.length, groups: IMAGE_GROUPS.map(([key, name]) => ({ key, name, count: groups[key].length })), all };
}
const imageLibrary = loadImages();
const headImages = imageLibrary.groups.find(g => g.key === 'avatar')?.name ? (imageLibrary.all.filter(r => r.group === 'avatar')) : [];

// Any entity carrying a client icon/skill/head image gets a ready-to-render URL.
const iconUrl = n => n ? '/cdn/res/data/ico_jpg/icon_' + n + '.jpg' : '';
const hasBig = n => fs.existsSync(path.join(CDN_ROOT, 'res/data/ico_big', 'ico' + n + '.png'));
const bigIconUrl = n => hasBig(n) ? '/cdn/res/data/ico_big/ico' + n + '.png' : '';
const skillImages = Object.fromEntries(skills.map(s => [s.id, {
  iconUrl: iconUrl(s.icon), iconBigUrl: bigIconUrl(s.iconBig) || iconUrl(s.icon),
}]));
const mountImages = Object.fromEntries(Object.entries(mountModels).map(([id, [, model]]) => [id, {
  iconUrl: iconUrl(itemAssets.assets.mounts[id]?.icon),
  model,
}]));
const headImageById = id => '/cdn/v/7c1bebf98598/img/brand/avatar-head_1_' + id + '.png';


const PAGE = path.join(__dirname, '../../public/admin.html');
const MIN_TOKEN = 16;
const LOOPBACK = /^(::ffff:)?127\.\d+\.\d+\.\d+$|^::1$/;
const LOCAL_HOST = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/i;
const HEADER = 'x-vlcm-admin';
const RELOGIN_NOTICE = 'Nhân vật vừa được quản trị viên cập nhật. Vui lòng vào lại game.';
const digest = s => crypto.createHash('sha256').update(String(s)).digest();
const skillById = new Map(skills.map(s => [s.id, s]));
const itemById = new Map(itemDefinitions.map(d => [d.id, d]));
// Icon URL (every catalog item has its small icon in the mirror) and the client's quality colour.
const itemLook = d => ({ iconUrl: itemAssets.iconUrl(d), iconBigUrl: itemAssets.iconBigUrl(d), color: d?.quality ? itemAssets.assets.qualityColors[d.quality] : '' });
const STAT_KEYS = ['attack', 'defence', 'crit', 'dodge', 'hp', 'mp', 'sp', 'attackSpeed', 'moveSpeed',
  'limitGrade', 'party', 'position', 'model', 'durability', 'buyPrice', 'salePrice', 'drugType', 'drugValue'];
const itemMeta = d => {
  const stats = {};
  for (const k of STAT_KEYS) if (d[k]) stats[k] = d[k];
  return {
    id: d.id, name: d.name, desc: d.desc || '', kind: d.kind ?? 1,
    position: d.position || 0, stack: d.stack ?? 1, quality: d.quality ?? 0,
    limitGrade: d.limitGrade ?? 0, party: d.party ?? 0, stats,
    source: d.source || (d.id >= 900000 ? 'local' : d.desc ? 'publisher' : 'client'),
    ...itemLook(d),
  };
};
const STAT_NAMES = { attack: 'Tấn công', defence: 'Phòng thủ', crit: 'Chí mạng', dodge: 'Né tránh', hp: 'Sinh lực', mp: 'Nội lực', sp: 'Thể lực', attackSpeed: 'Tốc đánh', moveSpeed: 'Tốc chạy', durability: 'Độ bền', buyPrice: 'Giá mua', salePrice: 'Giá bán', drugType: 'Loại thuốc', drugValue: 'Giá trị thuốc' };
const SOURCE_NAMES = { publisher: 'Nhà phát hành', captured: 'Bắt từ server gốc', client: 'Client gốc', local: 'Local (tự dựng)' };
  const achievementRows = Array.isArray(loadAchievementCatalog()) ? loadAchievementCatalog() : (loadAchievementCatalog().rows || []);
const talentRows = [];
try {
  const raw = require('../../data/thien-phu.json');
  const list = raw.talents || raw.rows || raw.items || [];
  for (const t of list) if (t && Number.isInteger(t.id)) talentRows.push({ id: t.id, name: t.name || `#${t.id}` });
} catch {}

module.exports = function createAdmin({
  token, allowRemote = false, local = false, roles, save, flush, init, grant, online, refresh, kick, notice,
  transfer, landing, scenes, accounts, createRole, removeRole, log = console.log,
}) {
  const open = local === true && !allowRemote;
  const hasToken = typeof token === 'string' && token.length >= MIN_TOKEN;
  const enabled = open || hasToken;
  const expected = hasToken ? digest(token) : null;
  const failures = new Limiter({ limit: 10, windowMs: 15 * 60 * 1000 });

  const catalog = {
    maxLevel: MAX_LEVEL,
    items: itemDefinitions.map(d => ({ id: d.id, name: d.name, kind: d.kind ?? 1, position: d.position || 0, stack: d.stack || 99, limitGrade: d.limitGrade ?? 1, party: d.party ?? 0, ...itemLook(d) })),
    allItems: itemDefinitions.map(itemMeta),
    statNames: STAT_NAMES,
    sourceNames: SOURCE_NAMES,
    partyNames: Object.fromEntries(partyChangeRules.parties.map(p => [p.party, p.name])),
    forgeMax: {
      stars: equipUpgrade.cfg.strengthen.maxLevel,
      innate: equipUpgrade.cfg.innate.maxLevel,
      ascend: equipUpgrade.cfg.ascend.maxLevel,
      gems: (equipUpgrade.cfg.gem?.slots || 5),
      opts: (equipUpgrade.cfg.reroll?.max || 5),
    },
    skills: skills.map(s => ({ id: s.id, name: s.name, desc: s.desc || '', party: s.party, tab: s.tab, needLevel: s.needLevel || 0, ...skillImages[s.id] })),
    skillGroups: SKILL_GROUPS.map(g => ({ key: g.key, name: g.name, tabs: g.tabs })),
    upgradeItems: upgradeItems.map(d => d.id),
    gearSets: [...gearSets.values()].map(s => ({ key: s.key, name: s.name, slots: s.rows.length })),
    titles: titleDefinitions.map(d => ({ id: d.id, name: d.name, kind: d.value ? 'ranked' : d.earned ? 'earned' : 'granted' })),
    achievements: achievementRows.map(d => ({ id: d.id, name: d.name, point: d.point || 0, title: d.title || '' })),
    talents: (() => {
      try {
        const raw = require('../../data/thien-phu.json');
        const list = raw.talents || raw.rows || raw.items || raw.skills || [];
        return list.filter(t => t && Number.isInteger(t.id)).map(t => ({ id: t.id, name: t.name || '#' + t.id }));
      } catch { return []; }
    })(),
    pointNames: POINT_NAMES,
    head: { min: HEAD_MIN, max: HEAD_MAX },
    guildRanks: GUILD_RANKS,
    tasks: taskDefinitions.map(d => ({ id: d.id, name: d.name, level: d.level, objectives: d.objectives.length })),
    buffs: Object.entries(itemBuffRules.rules).map(([id, rule]) => ({
      id: Number(id), name: itemById.get(Number(id))?.name || `#${id}`, duration: rule.duration,
    })),
    mounts: Object.entries(mountModels).map(([id, [name, model, speed]]) => ({ id: Number(id), name, model, speed, ...mountImages[id] })),
    mountSlotMax: growth.rules.maxSlots,
    mountGrade: growth.rules.maxGrade,
    trainingStances: TRAINING_STANCES,
    longChauMax: meridianCfg.longChauMax,
    scenes: [...scenes.values()].map(s => ({ id: s.id, name: s.name })).sort((a, b) => a.id - b.id),
    images: imageLibrary,
    headImages,
    headImage: headImageById,
  };

  function summary(r) {
    return { id: r.id, name: r.name, account: r.account, party: r.party, level: r.level || 1, scene: r.scene, online: !!online(r), vipTitle: r.vipTitle === true };
  }
  function itemRow(it) {
    const d = itemById.get(it.id);
    return { slot: it.slot, id: it.id, count: it.count || 1, name: d?.name || `#${it.id}`, kind: d?.kind ?? 1, position: d?.position || 0, icon: d ? d.iconBig ?? d.icon : 0, forge: { stars: Array.isArray(it.stars) ? it.stars.filter(s => s > 0).length : 0, innate: it.innate || 0, ascend: it.ascend || 0, gems: (it.gems || []).length, opts: (it.opts || []).length }, ...itemLook(d) };
  }
  // The guild this character belongs to, read the same way guild.cjs reads it.
  function guildOf(r) {
    const g = roles().map(v => v.guildData).filter(Boolean).find(g => g.members.some(m => m.id === r.id));
    if (!g) return null;
    const me = g.members.find(m => m.id === r.id);
    const leader = roles().find(v => v.id === g.members.find(m => m.rank === 1)?.id);
    return {
      id: g.id, name: g.name, notice: g.notice || '', flagName: g.flagName || '', autoJoin: g.autoJoin === true,
      members: g.members.length, copper: g.copper || 0, leader: leader?.name || '',
      rank: me.rank, title: me.title || '', gong: me.gong || 0,
    };
  }
  function detail(r) {
    init(r);
    const inv = r.inventory;
    return {
      ...summary(r),
      head: r.head, sex: r.sex,
      exp: r.exp || 0, expNext: requiredExp(r.level || 1), free: r.free, points: r.points,
      copper: r.copper, gold: r.wallet.gold, locked: r.wallet.locked || 0,
      zhenqi: r.zhenqi, sceneName: scenes.get(r.scene)?.name || '', x: r.x, y: r.y,
      pages: inv.pages,
      worn: inv.slots.filter(it => it.slot < 100).sort((a, b) => a.slot - b.slot).map(itemRow),
      bag: inv.slots.filter(it => it.slot >= 100).sort((a, b) => a.slot - b.slot).map(itemRow),
      skills: Object.entries(r.known).map(([id, k]) => ({ id: Number(id), level: k.level, name: skillById.get(Number(id))?.name || `#${id}` })).sort((a, b) => a.id - b.id),
      learnable: grantable(r).map(s => s.id),
      mounts: r.mounts.list.map(m => ({
        id: m.id, horseId: m.horseId, name: mountModels[m.horseId]?.[0] || `#${m.horseId}`,
        grade: m.grade, quality: m.quality, savvy: m.savvy, dream: m.dream, skillCount: (m.skills || []).length,
        riding: r.mounts.rideId === m.id, fighting: r.mounts.fightId === m.id, gear: (m.gear || []).map(itemRow),
      })),
      mountSlots: r.mounts.maxSlot,
      mountSkins: { unlocked: Object.keys(r.mounts.skins || {}).length, ride: r.mounts.rideSkin || 0, fight: r.mounts.fightSkin || 0 },
      meridian: {
        tier: r.meridian.tier, qihaiDone: r.meridian.qihai.filter(q => q.done).length, qihaiTotal: r.meridian.qihai.length,
        longChauUsed: r.meridian.longChauUsed || 0, hoThe: r.meridian.hoThe === true,
      },
      training: { stance: r.training?.dichCanKinhStance || 0 },
      kungfu: kungfuSummary(r),
      weapon: weaponSummary(r),
      tasks: {
        active: Object.keys(r.tasks?.active || {}).map(Number),
        completed: Object.keys(r.tasks?.completed || {}).map(Number),
      },
      guild: guildOf(r),
      guilds: roles().map(v => v.guildData).filter(Boolean).map(g => ({ id: g.id, name: g.name, members: g.members.length })),
      buffs: Object.entries(r.combat?.effects || {})
        .filter(([id]) => itemBuffRules.rules[id])
        .map(([id, e]) => ({ id: Number(id), name: itemById.get(Number(id))?.name || `#${id}`, until: e.until || 0 })),
      seals: { foot: r.langbaSeals?.footUntil || 0, mount: r.langbaSeals?.mountUntil || 0, learned: !!r.known?.[58007] },
      mall: { day: r.mallPurchases?.day || '', rows: Object.keys(r.mallPurchases?.rows || {}).length },
      titleShowAll: r.titles?.showAll !== false,
      // `owned` is what the game shows (ranking, earned or granted); `granted` is the hand-out itself.
      titles: titleDefinitions.map(d => ({
        id: d.id, name: d.name,
        kind: d.value ? 'ranked' : d.earned ? 'earned' : 'granted',
        owned: titleHolders(d, roles()).has(r.id),
        granted: d.flag ? r[d.flag] === true : (r.titlesGranted || []).includes(d.id),
        hidden: (r.titles?.hidden || []).includes(d.id),
      })),
    };
  }

  function bearer(req) {
    const header = String(req.headers.authorization || '');
    return header.startsWith('Bearer ') ? header.slice(7) : '';
  }
  const authorized = given => open || crypto.timingSafeEqual(digest(given), expected);

  async function body(req) {
    let raw = '';
    for await (const chunk of req) { raw += chunk; if (raw.length > 65536) throw new AdminError('Dữ liệu quá lớn.'); }
    if (!raw) return {};
    let b;
    try { b = JSON.parse(raw); } catch { throw new AdminError('JSON không hợp lệ.'); }
    if (!b || typeof b !== 'object' || Array.isArray(b)) throw new AdminError('JSON không hợp lệ.');
    return b;
  }

  // Runs one action on one role, persists it, then refreshes or re-logs the player if online.
  async function act(r, action, b, ip) {
    init(r);
    const ws = online(r), ctx = { roles, grant, relogin: false };
    let message;
    if (action === 'teleport') {
      const scene = int(b.scene, 1, 2 ** 31 - 1, 'Bản đồ');
      if (!scenes.has(scene)) throw new AdminError('Không có bản đồ này.');
      if (ws) { if (!ws.entity || !transfer(ws, scene)) throw new AdminError('Không dịch chuyển được lúc này (đang bay, bị khống chế hoặc chưa vào bản đồ).'); }
      else { const point = landing(scene); if (!point) throw new AdminError('Bản đồ này chưa có điểm đứng hợp lệ.'); Object.assign(r, { scene }, point); }
      message = `Đã dịch chuyển tới ${scenes.get(scene).name} (${r.x}, ${r.y}).`;
    } else if (action === 'kick') {
      if (!ws) throw new AdminError('Nhân vật không online.');
      ctx.relogin = true; message = 'Đã đưa nhân vật ra khỏi game.';
    } else if (action === 'password') {
      if (!validPassword(b.password)) throw new AdminError(`Mật khẩu cần ${PASSWORD_MIN}–${PASSWORD_MAX} ký tự.`);
      await accounts().setPassword(r.account, await hashPassword(b.password));
      message = `Đã đặt mật khẩu mới cho tài khoản ${r.account}.`;
    } else if (action === 'account-lock') {
      const store = accounts();
      if (typeof store.setLocked !== 'function') throw new AdminError('Kho tài khoản không hỗ trợ khóa.');
      const lock = b.locked !== false;
      if (lock && !await store.get(r.account)) throw new AdminError(`Tài khoản ${r.account} chưa có mật khẩu nên chưa đăng nhập được; không cần khóa.`);
      await store.setLocked(r.account, lock);
      // Locking takes a player offline: the session is dead, so the client cannot come back.
      if (lock) ctx.relogin = true;
      message = lock
        ? `Đã khóa tài khoản ${r.account}: không đăng nhập được cho tới khi mở khóa.`
        : `Đã mở khóa tài khoản ${r.account}.`;
    } else {
      const spec = ACTIONS[action];
      if (!spec) throw new AdminError('Thao tác không hợp lệ.');
      message = spec.run(r, b, ctx);
      if (!spec.live) ctx.relogin = true;
    }
    save();
    await flush();
    const safe = { ...b }; if ('password' in safe) safe.password = '***';
    log(`[admin] ${ip} ${action} role=${r.id} (${r.name}) ${JSON.stringify(safe)}`);
    if (ws && action !== 'password') {
      if (ctx.relogin) { notice(ws, RELOGIN_NOTICE); kick(ws); message += ' Người chơi đang online đã được đưa ra để vào lại game.'; }
      else if (action !== 'teleport') { refresh(ws); notice(ws, 'Nhân vật vừa được quản trị viên cập nhật.'); }
    }
    return message;
  }

  // Creates a character on an existing account, the same shape /api/role/create builds.
  async function create(b, ip) {
    if (typeof createRole !== 'function') throw new AdminError('Máy chủ không hỗ trợ tạo nhân vật từ trang quản trị.');
    const account = String(b.account ?? '').trim().toLowerCase();
    if (!account) throw new AdminError('Cần tên tài khoản sở hữu nhân vật.');
    if (!roles().some(v => String(v.account).toLowerCase() === account) && !await accounts().get(account))
      throw new AdminError(`Tài khoản ${account} không tồn tại. Hãy đăng ký trước ở trang /dang-ky/.`);
    const name = String(b.name ?? '').trim();
    if (!name || name.length > 24 || [...name].some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127))
      throw new AdminError('Tên: 1–24 ký tự, không chứa ký tự điều khiển.');
    if (roles().some(v => v.name.toLowerCase() === name.toLowerCase())) throw new AdminError(`Tên "${name}" đã có nhân vật khác dùng.`);
    const role = createRole({
      account, name,
      party: int(b.party ?? 1, 1, 4, 'Phái'),
      head: int(b.head ?? 10, HEAD_MIN, HEAD_MAX, 'Kiểu đầu'),
      sex: int(b.sex ?? 0, 0, 1, 'Giới tính'),
    });
    init(role);
    save();
    await flush();
    log(`[admin] ${ip} role-create role=${role.id} (${role.name}) account=${account}`);
    return { message: `Đã tạo nhân vật ${role.name} (ID ${role.id}) cho tài khoản ${account}.`, role: detail(role) };
  }

  // Deletes a character for good. The name must be retyped, so a stray click cannot do it.
  async function destroy(r, b, ip) {
    if (typeof removeRole !== 'function') throw new AdminError('Máy chủ không hỗ trợ xóa nhân vật từ trang quản trị.');
    if (String(b.confirmName ?? '').trim() !== r.name) throw new AdminError(`Hãy nhập đúng tên "${r.name}" để xác nhận xóa.`);
    const ws = online(r);
    if (ws) { notice(ws, 'Nhân vật đã bị quản trị viên xóa.'); kick(ws); }
    // A guild lives on its founder's role, so deleting the founder would take the guild with it.
    const own = roles().map(v => v.guildData).filter(Boolean).find(g => g.members.some(m => m.id === r.id));
    const founder = !!r.guildData;
    if (own) {
      if (founder) { for (const v of roles()) if (v.guildData?.id === own.id) delete v.guildData; }
      else own.members = own.members.filter(m => m.id !== r.id);
    }
    const { id, name, account } = r;
    removeRole(r);
    save();
    await flush();
    log(`[admin] ${ip} delete role=${id} (${name}) account=${account}`);
    return `Đã xóa vĩnh viễn nhân vật ${name} (ID ${id}) của tài khoản ${account}` +
      (own ? (founder ? `; bang ${own.name} do nhân vật này lập nên đã giải tán` : `; đã rút khỏi bang ${own.name}`) : '') + '.';
  }

  async function api(req, res, route, ip) {
    const json = (o, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(o)); };
    if (!allowRemote && !LOOPBACK.test(ip)) return json({ ok: false, error: 'Trang quản trị chỉ mở cho truy cập từ chính máy chủ (localhost).' }, 403);
    if (open && !LOCAL_HOST.test(String(req.headers.host || ''))) return json({ ok: false, error: 'Hãy mở trang quản trị qua http://localhost.' }, 403);
    if (req.headers[HEADER] !== '1') return json({ ok: false, error: 'Thiếu header X-VLCM-Admin.' }, 403);
    const wait = failures.blocked(ip);
    if (wait) { res.setHeader('Retry-After', String(wait)); return json({ ok: false, error: 'Sai mã quá nhiều lần, thử lại sau.' }, 429); }
    const given = bearer(req);
    if (!authorized(given)) {
      if (given) failures.hit(ip); // opening the page without a saved token is not a guess
      return json({ ok: false, error: given ? 'Mã quản trị không đúng.' : 'Cần mã quản trị.' }, 401);
    }
    try {
      if (req.method === 'GET' && route === 'me') return json({ ok: true, open });
      if (req.method === 'GET' && route === 'catalog') return json({ ok: true, ...catalog });
      if (req.method === 'GET' && route === 'roles') {
        const q = String(new URL(req.url, 'http://x').searchParams.get('q') || '').trim().toLowerCase();
        const list = roles().filter(r => !q || String(r.id) === q || r.name.toLowerCase().includes(q) || String(r.account).toLowerCase().includes(q));
        return json({ ok: true, total: list.length, roles: list.slice(0, 200).map(summary) });
      }
      if (req.method === 'POST' && route === 'role-create') {
        const { message, role } = await create(await body(req), ip);
        return json({ ok: true, message, role });
      }
      const m = /^roles\/(\d+)(?:\/([a-z-]+))?$/.exec(route);
      const r = m && roles().find(v => v.id === Number(m[1]));
      if (m && !r) return json({ ok: false, error: 'Không tìm thấy nhân vật.' }, 404);
      if (m && req.method === 'GET' && !m[2]) {
        const row = await accounts().get(String(r.account).toLowerCase());
        return json({ ok: true, role: { ...detail(r), accountKnown: !!row, accountLocked: !!row?.lockedAt } });
      }
      // Deleting removes the character, so there is no detail to send back afterwards.
      if (m && req.method === 'POST' && m[2] === 'delete') {
        const message = await destroy(r, await body(req), ip);
        return json({ ok: true, message, deleted: true });
      }
      if (m && req.method === 'POST' && m[2]) {
        const message = await act(r, m[2], await body(req), ip);
        const row = await accounts().get(String(r.account).toLowerCase());
        return json({ ok: true, message, role: { ...detail(r), accountKnown: !!row, accountLocked: !!row?.lockedAt } });
      }
      return json({ ok: false, error: 'Không có API này.' }, 404);
    } catch (error) {
      if (error instanceof AdminError) return json({ ok: false, error: error.message }, 400);
      throw error;
    }
  }

  // Returns true when the request belonged to the admin panel.
  async function handle(req, res, p, ip) {
    if (p !== '/admin' && !p.startsWith('/admin/') && !p.startsWith('/admin-api/')) return false;
    if (!enabled) { res.writeHead(404); res.end('Not found'); return true; }
    if (p === '/admin') { res.writeHead(301, { Location: '/admin/' }); res.end(); return true; }
    if (p === '/admin/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'none'",
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
      });
      res.end(fs.readFileSync(PAGE));
      return true;
    }
    if (p.startsWith('/admin-api/')) { await api(req, res, p.slice(11), ip); return true; }
    res.writeHead(404); res.end('Not found'); return true;
  }

  return { enabled, open, handle, detail };
};

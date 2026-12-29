const $ = (id) => document.getElementById(id);
const actionDialog = $('action-dialog');
const detailDialog = $('detail-dialog');
const form = $('action-form');
const createForm = $('create-form');
let machines = [];
let backend = '';
let localBackendAvailable = false;
let localPlatform = '';
let detailVM;
let busy = false;
let selected = null;
let timer;
let submittingCreate = false;
let probingHost = false;
let consoleMode = '';
let signedInEmail = '';
let signingIn = false;
const sections = {machines: 'Machines', create: 'New machine', settings: 'Settings', activity: 'Activity', guide: 'CLI guide'};
const oldSettingsRoutes = new Map([['hosts', 'hosts'], ['relays', 'relay'], ['dns', 'dns'], ['domains', 'dns']]);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function api(url, options) {
  const response = await fetch(url, options);
  if (response.ok) return response.json();
  if (response.status === 401 && consoleMode !== 'local') {
    signingIn = true;
    location.assign('/signin');
    throw new Error('Sign in to continue.');
  }
  const error = await response.json().catch(() => ({}));
  throw new Error(error.error || `Request failed (${response.status})`);
}

function announce(message) {
  const toast = $('toast');
  toast.textContent = message;
  toast.hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => { toast.hidden = true; }, 2500);
}

function page() {
  const hash = location.hash;
  const [route, destination] = hash.slice(1).split('/');
  const legacyDestination = oldSettingsRoutes.get(route);
  let view = Object.hasOwn(sections, route) ? route : 'machines';
  if (legacyDestination) view = 'settings';
  if (route === 'machines' && destination === 'new') view = 'create';
  for (const section of Object.keys(sections)) $(section).hidden = view !== section;
  $('crumb').textContent = sections[view];
  for (const link of document.querySelectorAll('[data-nav]')) {
    if (link.dataset.nav === (view === 'create' ? 'machines' : view)) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const target = view === 'settings' && $(`settings-${legacyDestination || destination}`);
  if (target) {
    target.scrollIntoView();
    target.focus({preventScroll: true});
  } else window.scrollTo(0, 0);
  if (view === 'settings') {
    void Promise.all([refreshHosts(), refreshRelayHost(), refreshDNSProfiles(), refreshCloudInit(), refreshSSHKeys(), refreshAdmins()]).then(() => {
      if (target && location.hash === hash && document.activeElement === target) target.scrollIntoView();
    });
  }
  if (view === 'create') {
    syncProvision();
    void populateComputeHosts();
    void refreshDNSProfiles();
    void refreshRelayHost();
    void refreshSSHKeys();
  }
}

function showDetails(vm, focusSSH = false) {
  const sameMachine = detailVM?.id === vm.id && detailDialog.open;
  detailVM = vm;
  const macOS = vm.backend === 'tart';
  const publicSSH = vm.public_ssh;
  $('open-ssh').hidden = !publicSSH || !localPlatform.startsWith('darwin/');
  $('open-ssh').disabled = vm.status !== 'running';
  $('run-guest').disabled = busy || vm.status !== 'running';
  $('unlock-data').hidden = !vm.encrypted_data_gib;
  $('unlock-data').disabled = busy || vm.status !== 'running';
  $('edit-network').hidden = macOS;
  $('edit-network').disabled = busy;
  $('vm-ssh').hidden = macOS;
  $('ssh-handoff').hidden = macOS;
  $('detail-title').textContent = vm.name;
  $('detail-host').textContent = vm.host === 'local' ? 'On this machine' : `Hosted on ${vm.host}`;
  const dt = $('detail-data');
  dt.replaceChildren();
  for (const [label, value] of [
    ['Status', vm.status], ['Guest type', macOS ? 'macOS VM (Tart)' : vm.mode === 'vm' ? 'Virtual machine' : 'Container'],
    ['vCPUs', vm.cpu], ['RAM', `${vm.memory_gib} GiB`], ['Disk', `${vm.disk_gib} GiB`],
    ['VM storage encrypted', vm.encrypted_vm_storage ? 'Yes' : 'No'],
    ...networkDomains.filter(domain => belongsToVM(domain, vm)).flatMap(domain => [
      ['Public domain', domain.domain],
      ['DNS', domain.dns_ready ? 'Ready' : 'Pending'],
      ...(domain.certificate_ready ? [['TLS certificate', '/opt/vm-studio/tls/certs']] : []),
    ]),
    ...(vm.domain && !networkDomains.some(domain => belongsToVM(domain, vm)) ? [['Public domain', vm.domain]] : []),
  ]) {
    dt.append(el('dt', label), el('dd', String(value)));
  }
  $('public-ssh-command').hidden = !publicSSH;
  $('detail-copy').hidden = !publicSSH;
  $('detail-ssh').textContent = publicSSH?.command || '';
  $('detail-copy').dataset.copy = publicSSH?.command || '';
  $('detail-ssh-key-note').hidden = !publicSSH || publicSSH.has_identity;
  const status = $('public-ssh-status');
  status.textContent = vm.status !== 'running' ? 'Start this machine to use public SSH.' : '';
  status.hidden = !status.textContent;
  $('public-ssh-setup').hidden = !!publicSSH || vm.status !== 'running';
  $('setup-public-ssh').disabled = busy;
  if (!sameMachine) { $('ssh-handoff').open = false; }
  $('copy-ssh-key').hidden = !vm.managed_ssh_key;
  $('copy-ssh-details').textContent = publicSSH ? 'Copy connection details' : 'Copy LAN connection details';
  $('copy-ssh-details').disabled = vm.status !== 'running';
  if (!detailDialog.open) detailDialog.showModal();
  if (focusSSH) (publicSSH ? $('detail-copy') : $('vm-ssh-title')).focus();
}

function openAction(action, vm) {
  if (busy) return;
  selected = {action, vm};
  form.reset();
  $('form-error').hidden = true;
  const locked = action === 'start' && vm.status === 'locked';
  const wipe = action === 'wipe';
  const target = confirmationTarget(vm);
  $('key-field').hidden = !locked;
  $('exec-fields').hidden = action !== 'exec';
  form.elements.guest_command.disabled = action !== 'exec';
  form.elements.guest_command.required = action === 'exec';
  form.elements.guest_args.disabled = action !== 'exec';
  $('luks-field').hidden = action !== 'unlock';
  form.elements.luks_file.disabled = action !== 'unlock';
  form.elements.luks_file.required = action !== 'unlock';
  $('wipe-field').hidden = !wipe;
  $('wipe-target').textContent = wipe ? target : '';
  form.elements.confirm.disabled = !wipe;
  form.elements.confirm.required = wipe;
  form.elements.vm_key.disabled = !locked;
  form.elements.vm_key.required = locked;
  const label = {start: 'Start VM', stop: 'Stop VM', wipe: 'Wipe VM', exec: 'Run guest command', unlock: 'Unlock data disk'}[action];
  $('dialog-title').textContent = label;
  $('dialog-copy').textContent = wipe ? `Permanently delete ${target} and its disks. This also releases networking and relays managed by vm-studio.`
    : locked ? `Start ${target} using the local file that holds its storage passphrase.`
    : action === 'exec' ? `Run a command inside ${target} and show its output.`
    : action === 'unlock' ? `Unlock the encrypted data volume on ${target}.`
    : action === 'stop' ? `Shut down ${target} and keep its disks.` : `Boot ${target} from its existing disk.`;
  $('submit-action').textContent = label;
  $('submit-action').disabled = wipe;
  $('submit-action').classList.toggle('danger', wipe);
  actionDialog.showModal();
}

function renderMachines() {
  $('total').textContent = machines.length;
  $('running').textContent = machines.filter((vm) => vm.status === 'running').length;
  $('cpu').textContent = machines.reduce((sum, vm) => sum + vm.cpu, 0);
  $('memory').textContent = `${machines.reduce((sum, vm) => sum + vm.memory_gib, 0)} GiB`;
  const inventory = $('inventory');
  if (machines.length === 0) {
    const empty = el('div', '', 'empty');
    const icon = el('span', '▤', 'metric-icon empty-icon');
    icon.setAttribute('aria-hidden', 'true');
    const button = el('a', 'Create a machine', 'secondary');
    button.href = '#machines/new';
    empty.append(icon, el('strong', 'No VMs found'), el('span', 'Create a guest to get started.'), button);
    inventory.replaceChildren(empty);
    return;
  }
  const container = el('div', '', 'table-scroll');
  const table = el('table');
  const head = el('tr');
  for (const label of ['Machine', 'Status', 'Resources', 'Actions']) {
    const cell = el('th', label);
    cell.scope = 'col';
    head.append(cell);
  }
  table.createTHead().append(head);
  const body = table.createTBody();
  for (const vm of machines) {
    const row = body.insertRow();
    const identity = row.insertCell();
    const name = el('button', vm.name, 'machine-name');
    name.type = 'button';
    name.addEventListener('click', () => showDetails(vm));
    const host = vm.host === 'local' ? 'Local' : vm.host;
    const domain = networkDomains.find(item => belongsToVM(item, vm))?.domain || vm.domain;
    identity.append(name, el('span', [host, domain].filter(Boolean).join(' · '), 'machine-location'));
    row.insertCell().append(el('span', vm.status, `pill status-${vm.status}`));
    row.insertCell().append(el('span', `${vm.cpu} vCPU · ${vm.memory_gib} GiB`, 'resources'));
    const actions = el('div', '', 'row-actions');
    if (vm.backend !== 'tart') {
      const ssh = el('button', 'SSH', 'secondary');
      ssh.type = 'button';
      ssh.setAttribute('aria-label', `SSH details for ${vm.host}/${vm.name}`);
      ssh.addEventListener('click', () => showDetails(vm, true));
      actions.append(ssh);
    }
    const action = vm.status === 'running' ? 'stop' : 'start';
    const button = el('button', action === 'start' ? 'Start' : 'Stop', 'secondary power');
    button.type = 'button';
    button.disabled = busy || !['running', 'stopped', 'locked', 'suspended'].includes(vm.status) ||
      (vm.backend === 'tart' && action === 'start' && !vm.provisioned);
    button.addEventListener('click', () => openAction(action, vm));
    actions.append(button);
    const wipe = el('button', 'Wipe', 'secondary wipe');
    wipe.type = 'button';
    wipe.setAttribute('aria-label', `Wipe ${vm.host}/${vm.name}`);
    wipe.disabled = busy || vm.status === 'unknown';
    wipe.addEventListener('click', () => openAction('wipe', vm));
    actions.append(wipe);
    row.insertCell().append(actions);
  }
  container.append(table);
  inventory.replaceChildren(container);
}

let refreshingInventory = false;
let refreshAgain = false;
async function refreshInventory() {
  if (refreshingInventory) { refreshAgain = true; return; }
  refreshingInventory = true;
  $('refresh').disabled = true;
  try {
    const data = await api('/api/vms');
    const warning = $('inventory-warning');
    warning.hidden = !data.inventory_warning;
    warning.textContent = data.inventory_warning ? `Inventory incomplete. ${data.inventory_warning}` : '';
    machines = data.vms;
    if (detailDialog.open) {
      const current = machines.find(vm => vm.id === detailVM.id && vm.host === detailVM.host);
      if (current && (current.public_ssh?.command !== detailVM.public_ssh?.command
        || ['status', 'domain', 'managed_ssh_key'].some(field => current[field] !== detailVM[field]))) {
        showDetails(current);
      }
    }
    backend = data.backend;
    localBackendAvailable = data.backend_available;
    localPlatform = data.platform;
    if (!$('create').hidden && createForm.elements.host.value === 'local') syncProvision();
    $('platform').textContent = data.platform + (backend ? ` · ${backend === 'lima' ? 'Lima' : 'Incus'}` : '');
    $('backend-notice').hidden = data.backend_available;
    if (!data.backend_available) {
      $('backend-title').textContent = backend === 'lima' ? 'Lima is required for local VMs'
        : backend === 'incus' ? 'Incus is required for local VMs' : 'Local virtualization is unavailable';
      $('backend-copy').textContent = backend === 'lima' ? 'Install Lima to provision guests on this Mac.'
        : backend === 'incus' ? 'Install and initialize Incus on this host.' : 'Local VMs require Apple Silicon macOS or Linux with Incus.';
    }
    renderMachines();
  } catch (error) {
    $('inventory').replaceChildren(el('div', error.message, 'empty error'));
  } finally {
    $('refresh').disabled = false;
    refreshingInventory = false;
    if (refreshAgain) {
      refreshAgain = false;
      void refreshInventory();
    }
  }
}

function showActivity(activity) {
  updateNetworkSave(activity);
  const wasBusy = busy;
  busy = activity.status === 'running';
  const badge = $('activity-status');
  badge.textContent = {idle: 'Idle', running: 'Running', succeeded: 'Completed', failed: 'Failed'}[activity.status];
  badge.className = `pill status-${activity.status}`;
  $('activity-command').querySelector('code').textContent = activity.command?.join(' ') || 'vm-studio list';
  const output = $('activity-output');
  const atBottom = output.scrollHeight - output.scrollTop - output.clientHeight < 16;
  // Subprocesses may emit terminal colors. Keep the browser output as plain text.
  output.textContent = activity.output?.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '') || (busy ? 'Waiting for output…' : 'Operation output will appear here.');
  if (atBottom) output.scrollTop = output.scrollHeight;
  $('submit-create').disabled = busy || submittingCreate || probingHost;
  if (wasBusy !== busy) renderMachines();
}

function confirmationTarget(vm) {
  return `${vm.host}/${vm.name}`;
}

form.elements.confirm.addEventListener('input', () => {
  $('submit-action').disabled = form.elements.confirm.value !== confirmationTarget(selected.vm);
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const {action, vm} = selected;
  const fields = new FormData(form);
  const payload = {action, name: vm.name, vm_id: vm.id, host: vm.host};
  if (action === 'wipe') payload.confirm = fields.get('confirm');
  if (action === 'exec') {
    payload.command = [fields.get('guest_command').trim(), ...fields.get('guest_args').split(/\r?\n/).filter(Boolean)];
  } else if (action === 'unlock') {
    payload.luks_file = fields.get('luks_file');
  } else if (fields.get('vm_key')) {
    payload.vm_key = fields.get('vm_key');
  }
  $('submit-action').disabled = true;
  $('form-error').hidden = true;
  try {
    await submitVMAction(payload);
    actionDialog.close();
    if (action === 'exec') location.hash = '#activity';
    announce('Operation started');
  } catch (error) {
    $('form-error').textContent = error.message;
    $('form-error').hidden = false;
    $('submit-action').disabled = false;
  }
});

$('run-guest').addEventListener('click', () => { detailDialog.close(); openAction('exec', detailVM); });
$('unlock-data').addEventListener('click', () => { detailDialog.close(); openAction('unlock', detailVM); });
$('open-ssh').addEventListener('click', async () => {
  try {
    await post('/api/ssh', {host: detailVM.host, name: detailVM.name, vm_id: detailVM.id});
    announce('SSH terminal opened');
  } catch (error) { announce(error.message); }
});

function sshHandoff(vm, includeKey = false) {
  return post('/api/ssh-handoff', {host: vm.host, name: vm.name, vm_id: vm.id, include_key: includeKey});
}

async function copyHandoffText(button, readText, message) {
  button.disabled = true;
  try {
    if (!navigator.clipboard) throw new Error('Clipboard is unavailable');
    const text = readText();
    if (window.ClipboardItem && navigator.clipboard.write) {
      await navigator.clipboard.write([new ClipboardItem({'text/plain': text.then(value => new Blob([value], {type:'text/plain'}))})]);
    } else await navigator.clipboard.writeText(await text);
    announce(message);
  } catch (error) { announce(error.message); }
  finally { button.disabled = false; }
}

$('copy-ssh-key').addEventListener('click', ({currentTarget}) => {
  const vm = detailVM;
  void copyHandoffText(currentTarget, () => sshHandoff(vm, true).then(details => details.private_key),
    'Private key copied.');
});

$('copy-ssh-details').addEventListener('click', ({currentTarget}) => {
  const vm = detailVM;
  void copyHandoffText(currentTarget, async () => {
    const details = await sshHandoff(vm);
    const endpoint = vm.public_ssh || details.direct;
    if (!endpoint) throw new Error('No SSH address is available for this VM.');
    return [`SSH host: ${endpoint.host}`, `SSH port: ${endpoint.port}`, `SSH user: ${details.user}`,
      ...(details.fingerprint ? [`Host fingerprint: ${details.fingerprint}`] : [])].join('\n');
  }, 'Connection details copied.');
});

$('refresh').addEventListener('click', refreshInventory);
for (const button of document.querySelectorAll('.close-dialog')) button.addEventListener('click', () => button.closest('dialog').close());
document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy]');
  if (!button) return;
  try { await navigator.clipboard.writeText(button.dataset.copy); announce('Copied to clipboard'); }
  catch { announce('Clipboard is unavailable'); }
});
window.addEventListener('hashchange', page);

const hostForm = $('host-form');
const hostDialog = $('host-dialog');
const hostReports = new Map();
const checksInProgress = new Set();
let configuredHosts = [];
let editingHost = null;

function openHost(host = null) {
  editingHost = host;
  hostForm.reset();
  $('host-dialog-title').textContent = host ? `Edit ${host.name}` : 'Add host';
  $('host-form-error').hidden = true;
  $('save-host').disabled = false;
  hostForm.elements.name.disabled = host !== null;
  if (host) {
    for (const field of ['name', 'target', 'identity', 'port', 'known_hosts_file', 'incus_project']) {
      hostForm.elements[field].value = host[field] || '';
    }
    hostForm.elements.state_homes.value = host.state_homes.join('\n');
    hostForm.elements.sudo.checked = Boolean(host.sudo);
  }
  hostDialog.showModal();
}

const checkLabels = {
  ssh: 'SSH client', limactl: 'Lima', virtualization: 'VZ hardware support', kvm: 'KVM',
  incus_daemon: 'Incus daemon', incus_storage: 'Incus storage pools',
  incus_default_profile: 'Incus storage and network',
};

function renderHosts() {
  const cards = configuredHosts.map((host) => {
    const local = host.name === 'local';
    const report = hostReports.get(host.name);
    const checking = checksInProgress.has(host.name);
    const card = el('article', '', 'card host-card');
    const header = el('header', '', 'card-heading');
    const title = el('div');
    const detail = local ? 'This machine' : host.target + (host.port ? ` · Port ${host.port}` : '');
    title.append(el('h3', local ? 'Local host' : host.name), el('p', detail));
    const status = checking ? 'Checking…' : report?.error ? 'Unreachable' : report?.ready === true ? 'Ready'
      : report ? 'Needs setup' : 'Unchecked';
    const color = status === 'Ready' ? ' status-succeeded' : report && !checking ? ' status-failed' : '';
    header.append(title, el('span', status, 'pill' + color));
    card.append(header);
    if (report?.error) {
      card.append(el('p', report.error, 'host-error'));
    } else if (report) {
      const backendName = report.backend === 'lima' ? 'Lima VZ' : 'Incus';
      card.append(el('p', `${backendName} · ${report.os}/${report.arch} · ${report.logical_cpus} logical CPUs`, 'host-platform'));
      const checks = el('dl', '', 'host-checks');
      for (const [key, value] of Object.entries(report.checks)) {
        checks.append(el('dt', checkLabels[key] || key), el('dd', value === 'ok' ? 'Passed' : value, value === 'ok' ? 'check-passed' : 'check-failed'));
      }
      if (report.tools?.lima) checks.append(el('dt', 'Lima version'), el('dd', report.tools.lima));
      if (report.tools?.colima) checks.append(el('dt', 'Colima'), el('dd', report.tools.colima));
      card.append(checks);
    }
    const actions = el('footer', '', 'host-actions');
    const check = el('button', checking ? 'Checking…' : 'Check readiness', 'secondary');
    check.type = 'button';
    check.disabled = checking;
    check.addEventListener('click', () => checkHost(host));
    actions.append(check);
    if (!local) {
      const edit = el('button', 'Edit SSH', 'secondary');
      edit.type = 'button';
      edit.disabled = checking;
      edit.addEventListener('click', () => openHost(host));
      actions.append(edit);
    }
    card.append(actions);
    return card;
  });
  $('host-inventory').replaceChildren(...cards);
}

async function checkHost(host) {
  checksInProgress.add(host.name);
  renderHosts();
  try { hostReports.set(host.name, await api(`/api/hosts/${encodeURIComponent(host.name)}/check`, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'
  })); }
  catch (error) { hostReports.set(host.name, {error: error.message}); }
  finally {
    checksInProgress.delete(host.name);
    renderHosts();
  }
}

async function refreshHosts() {
  try {
    const data = await api('/api/hosts');
    configuredHosts = [{name: 'local'}, ...data.hosts];
    $('config-file').textContent = data.config_file;
    $('config-note').hidden = false;
    renderHosts();
  } catch (error) { $('host-inventory').replaceChildren(el('p', error.message, 'error')); }
}

$('add-host').addEventListener('click', () => openHost());
hostForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const fields = new FormData(hostForm);
  const host = {name: editingHost?.name || fields.get('name'), target: fields.get('target').trim(),
    identity: fields.get('identity').trim(), port: Number(fields.get('port')),
    known_hosts_file: fields.get('known_hosts_file').trim(), incus_project: fields.get('incus_project').trim(),
    state_homes: fields.get('state_homes').split(/\r?\n/).map((value) => value.trim()).filter(Boolean), sudo: fields.has('sudo')};
  $('save-host').disabled = true;
  $('host-form-error').hidden = true;
  try {
    await api('/api/hosts', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({host, edit: editingHost !== null})});
    hostReports.delete(host.name);
    hostDialog.close();
    announce('Host settings saved');
    await refreshHosts();
    void refreshInventory();
  } catch (error) {
    $('host-form-error').textContent = error.message;
    $('host-form-error').hidden = false;
    $('save-host').disabled = false;
  }
});

const provisionNetwork = $('provision-network');
const existingNetwork = $('existing-network');
const networkDialog = $('network-dialog');
const networkForm = $('network-form');
const relayHostForm = $('relay-host-form');
const dnsProfileForm = $('dns-profile-form');
const dnsProviderLabels = {route53: 'AWS Route 53', cloudflare: 'Cloudflare', digitalocean: 'DigitalOcean'};
let dnsProfiles = [];
let networkDomains = [];
let networkRelays = [];
let relayHost;
let relayHostError = false;
let editingDNSProfile;
let discoveredZones = [];
let editingNetwork;
let pendingNetwork;
let networkPoll;
let connected = false;
let chosenComputeHost = false;
let hostProbeSequence = 0;
const hostBackends = new Map();

function option(value, label) {
  const result = el('option', label);
  result.value = value;
  return result;
}

function post(url, data) {
  return api(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)});
}

async function submitVMAction(payload) {
  const activity = await post('/api/action', payload);
  if (!connected) showActivity(activity);
  return activity;
}

function belongsToVM(item, vm) {
  return item.vm === `${vm.host}/${vm.name}` && item.vm_id === vm.id;
}

async function refreshNetworking() {
  const [domains, relays] = await Promise.allSettled([api('/api/domains'), api('/api/relays')]);
  if (domains.status === 'fulfilled') networkDomains = domains.value;
  if (relays.status === 'fulfilled') networkRelays = relays.value;
  if (domains.status === 'fulfilled' && !refreshingInventory) renderMachines();
}

async function populateComputeHosts() {
  const select = createForm.elements.host;
  try {
    const {hosts} = await api('/api/hosts');
    const chosen = select.value;
    select.replaceChildren(option('local', 'This machine'));
    for (const host of hosts) select.append(option(host.name, host.name));
    if ([...select.options].some((item) => item.value === chosen)) select.value = chosen;
    if (!chosenComputeHost && !localBackendAvailable && hosts.length && select.value === 'local') select.value = hosts[0].name;
    await loadGuestOptions();
  } catch (error) {
    $('create-error').textContent = error.message;
    $('create-error').hidden = false;
  }
}

async function loadGuestOptions() {
  const name = createForm.elements.host.value;
  const request = ++hostProbeSequence;
  probingHost = name !== 'local' && !hostBackends.has(name);
  syncProvision();
  if (!probingHost) return;
  try {
    const options = await api(`/api/hosts/${encodeURIComponent(name)}/guest-options`);
    if (request === hostProbeSequence) hostBackends.set(name, options.backend);
  } catch {
    // Keep an unavailable host eligible for a later probe.
  } finally {
    if (request === hostProbeSequence) {
      probingHost = false;
      syncProvision();
    }
  }
}

const manualZone = ':manual';

function updateDNSChoices(container, preferred, preferredValidation) {
  const {network_dns: select, network_validation: validation} = container.closest('form').elements;
  const current = preferred ?? select.value;
  const currentValidation = preferredValidation ?? validation.value;
  select.replaceChildren(option('', 'No public domain'));
  validation.replaceChildren(option('', ''));
  for (const profile of dnsProfiles) {
    const label = `${profile.zone} · ${dnsProviderLabels[profile.provider]}`;
    select.append(option(profile.name, label));
    validation.append(option(profile.name, label));
  }
  select.append(option(manualZone, 'Custom domain (manual DNS)'));
  if ([...select.options].some(item => item.value === current)) select.value = current;
  if (dnsProfiles.some(row => row.name === currentValidation)) validation.value = currentValidation;
}

function networkPayload(container, name) {
  const fields = container.closest('form').elements;
  const manual = fields.network_dns.value === manualZone;
  const profile = dnsProfiles.find(row => row.name === fields.network_dns.value);
  const tenant = fields.network_tenant.value.trim() || name.trim();
  const base = manual ? fields.network_custom.value.trim()
    : profile ? (fields.network_root.checked ? profile.zone : tenant ? `${tenant}.${profile.zone}` : '') : '';
  return {relay: fields.network_relay.checked, domain: base.toLowerCase().replace(/\.$/, ''),
    dns_profile: profile?.name || '', validation_dns_profile: manual && !fields.network_validation.disabled ? fields.network_validation.value : '',
    acme_email: fields.network_contact.disabled ? '' : fields.network_contact.value.trim()};
}

const recordPreviews = new WeakMap();

function previewManualDNS(container, domain, target, validation, pending) {
  const list = container.querySelector('.dns-records');
  const status = container.querySelector('.network-record-status');
  const query = domain && (target || validation) ? new URLSearchParams({domain, target, validation}).toString() : '';
  const key = JSON.stringify([domain, target, validation, pending]);
  if (recordPreviews.get(container)?.key === key) return;
  clearTimeout(recordPreviews.get(container)?.timer);
  list.hidden = true;
  list.replaceChildren();
  status.textContent = domain ? pending : 'Enter a domain to see the records.';
  const preview = {key};
  recordPreviews.set(container, preview);
  if (!query) return;
  preview.timer = setTimeout(async () => {
    try {
      const records = await api('/api/domain-records?' + query);
      if (recordPreviews.get(container) !== preview) return;
      for (const {name, type, value} of records) {
        const row = el('li');
        row.append(el('span', type), el('code', name), el('code', value));
        list.append(row);
      }
      list.hidden = !records.length;
      status.textContent = target ? 'Publish these as DNS-only records.' : pending;
    } catch (error) {
      if (recordPreviews.get(container) === preview) status.textContent = error.message;
    }
  }, 250);
}

function syncNetwork(container, name, guest = null) {
  const fields = container.closest('form').elements;
  const binding = guest && networkDomains.find(item => belongsToVM(item, guest));
  const existingRelay = guest && networkRelays.find(item => belongsToVM(item, guest));
  const legacyRelay = guest?.rathole_server && !existingRelay;
  const immutable = !!(legacyRelay && guest?.domain);
  fields.network_relay.disabled = immutable || !!legacyRelay;
  fields.network_dns.disabled = immutable;
  const manual = fields.network_dns.value === manualZone;
  const managed = dnsProfiles.some(item => item.name === fields.network_dns.value);
  const wildcard = fields.network_wildcard.checked && (managed || manual);
  const showValidation = manual && wildcard;
  container.querySelector('.network-dns-hint').hidden = immutable || !!dnsProfiles.length
    || (!!fields.network_dns.value && !showValidation);
  if (fields.network_validation.options[0]) fields.network_validation.options[0].textContent = 'Select a saved DNS zone';
  fields.network_validation.required = showValidation;
  container.querySelector('.network-validation-note').hidden = immutable || !showValidation || !fields.network_validation.value;
  const tenant = managed && !fields.network_root.checked;
  for (const [selector, input, visible] of [
    ['.network-managed', fields.network_root, managed],
    ['.network-tenant-field', fields.network_tenant, tenant],
    ['.network-custom', fields.network_custom, manual],
    ['.network-wildcard', fields.network_wildcard, managed || manual],
    ['.network-validation', fields.network_validation, showValidation && !immutable],
    ['.network-contact', fields.network_contact, wildcard && !immutable],
  ]) {
    container.querySelector(selector).hidden = !visible;
    input.disabled = !visible || immutable;
  }
  fields.network_contact.required = wildcard && !immutable;
  fields.network_custom.required = manual && !immutable;
  fields.network_tenant.placeholder = name || 'app';
  const payload = networkPayload(container, name);
  if (immutable && manual) payload.validation_dns_profile = binding?.validation_dns_profile || '';
  const tenantValue = fields.network_tenant.value.trim();
  const originalTenant = binding?.dns_profile === fields.network_dns.value && binding?.domain === payload.domain;
  fields.network_tenant.setCustomValidity(tenant && tenantValue && !originalTenant && !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(tenantValue)
    ? 'Enter a single subdomain label, such as app.' : '');
  const base = immutable ? (binding?.domain || guest.domain) : payload.domain;
  const domainPreview = container.querySelector('.network-domain-preview');
  domainPreview.hidden = !base;
  domainPreview.textContent = base ? `${base} and *.${base}` : '';

  const relay = fields.network_relay.checked;
  const relayAddress = existingRelay?.host?.public_address
    || (guest?.rathole_server && (binding?.target || guest.rathole_server.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')))
    || relayHost?.public_address || '';
  const hint = container.querySelector('.network-relay-status');
  hint.hidden = !relay;
  if (relay) {
    hint.replaceChildren();
    if (relayAddress) {
      hint.textContent = `Public relay host ${relayAddress}`;
    } else if (relayHostError) {
      hint.textContent = 'Could not load the public relay host.';
    } else if (!relayHost) {
      hint.textContent = 'Checking the public relay host…';
    } else {
      const link = el('a', 'Configure a public relay host');
      link.href = '#settings/relay';
      link.addEventListener('click', () => container.closest('dialog')?.close());
      hint.append(link);
    }
  }

  container.querySelector('.manual-dns').hidden = !manual;
  if (manual) {
    const target = relay ? relayAddress : guest?.ip || '';
    let pending = 'Looking up the address records…';
    if (!target && relay) pending = hint.textContent;
    else if (!target) pending = guest ? 'This guest has no public IP. Connect it through Rathole.'
      : 'Address records will appear in Activity after the guest gets a public IP.';
    previewManualDNS(container, base, target, payload.validation_dns_profile, pending);
  }
  fields.network_custom.setCustomValidity(manual && base && !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(base)
    ? 'Enter a complete domain name, such as app.example.com.' : '');
}

function syncProvision() {
  const fields = createForm.elements;
  const hostBackend = fields.host.value === 'local' ? backend : hostBackends.get(fields.host.value);
  const supportsTart = hostBackend === 'lima';
  if (!probingHost && fields.mode.value === 'tart' && !supportsTart) fields.mode.value = 'vm';
  const expose = fields.mode.value !== 'tart' && fields.network_relay.checked;
  const supportsContainer = hostBackend === 'incus' && !expose;
  if (!probingHost && fields.mode.value === 'container' && !supportsContainer) fields.mode.value = 'vm';
  fields.mode.querySelector('[value=container]').disabled = !supportsContainer;
  const tartOption = fields.mode.querySelector('[value=tart]');
  tartOption.hidden = tartOption.disabled = !supportsTart;
  fields.mode.disabled = probingHost || (!supportsContainer && !supportsTart);
  const tart = fields.mode.value === 'tart';
  const container = fields.mode.value === 'container';
  let guestNote = 'A VM boots its own kernel. A system container shares the Linux host’s kernel and uses an isolated Ubuntu filesystem.';
  if (probingHost) guestNote = 'Checking which guest types this host supports…';
  else if (tart) guestNote = 'Requires Tart on the host. The guest boots headlessly with Xcode and uses its Tart guest agent for commands.';
  else if (expose) guestNote = 'Rathole requires an Ubuntu virtual machine.';
  else if (supportsTart) guestNote = 'This Apple Silicon host uses Lima for Ubuntu and Tart for macOS.';
  else if (!hostBackend) guestNote = 'Host capabilities unavailable. Check the host in Settings. System containers require Linux with Incus.';
  $('guest-type-note').textContent = guestNote;
  $('tart-image-field').hidden = fields.image.disabled = !tart;
  $('provision-access').hidden = $('provision-access-fields').disabled = tart;
  $('provision-bootstrap').hidden = fields.bootstrap.disabled = tart;
  fields.cpu.min = tart ? '2' : '1';
  fields.memory.min = tart ? '4' : '1';
  fields.disk.max = tart ? '65535' : '65536';
  const suggestedDisk = tart ? '120' : '50';
  if (fields.disk.value === fields.disk.defaultValue) fields.disk.value = suggestedDisk;
  fields.disk.defaultValue = suggestedDisk;
  $('disk-label').textContent = container ? 'Root filesystem (GiB)' : 'Boot disk (GiB)';
  $('disk-note').textContent = (tart ? 'Minimum capacity for macOS, Xcode, and build outputs.'
    : container ? 'Capacity for Ubuntu, installed software, and Docker data.' : 'Capacity for the OS, installed software, and Docker data.')
    + (hostBackend === 'incus' ? ' Root disk encryption is managed by the host’s Incus storage pool.' : '');
  const canEncryptDisk = supportsTart && !tart;
  const canAddLuks = !container && !tart;
  $('storage-options').hidden = !canEncryptDisk && !canAddLuks;
  $('vm-key-options').hidden = fields.provision_vm_key.disabled = !canEncryptDisk;
  $('data-key-options').hidden = fields.provision_luks_file.disabled = fields.luks_size.disabled = !canAddLuks;
  fields.luks_size.max = String(Number(fields.disk.value) - 1);
  if (!fields.provision_luks_file.value) fields.luks_size.removeAttribute('max');
  $('submit-create').textContent = container ? 'Create container' : 'Create VM';
  $('submit-create').disabled = busy || submittingCreate || probingHost;
  if (!tart) syncNetwork(provisionNetwork, fields.name.value);
}

createForm.addEventListener('submit', async event => {
  event.preventDefault();
  const fields = new FormData(createForm);
  const name = fields.get('name');
  const guestType = createForm.elements.mode.value;
  const tart = guestType === 'tart';
  const payload = {
    action: 'up', name, host: fields.get('host'), mode: tart ? 'vm' : guestType,
    cpu: Number(fields.get('cpu')), memory: Number(fields.get('memory')), disk: Number(fields.get('disk')),
  };
  if (tart) {
    payload.backend = 'tart';
    payload.image = fields.get('image')?.trim() || '';
  } else {
    const network = networkPayload(provisionNetwork, name);
    if (network.domain || network.relay) payload.network = network;
    const key = fields.get('ssh_key');
    payload.ssh_key = key === ':file' ? '' : key;
    payload.public_key = fields.get('public_key')?.trim() || '';
    payload.vm_key = fields.get('provision_vm_key')?.trim() || '';
    payload.luks_file = fields.get('provision_luks_file')?.trim() || '';
    payload.luks_size = Number(fields.get('luks_size'));
    payload.bootstrap = fields.get('bootstrap')?.trim() || '';
  }
  $('create-error').hidden = true;
  submittingCreate = true;
  syncProvision();
  try {
    await submitVMAction(payload);
    createForm.reset();
    syncGuestSSHKey();
    createForm.elements.network_dns.value = '';
    createForm.elements.network_validation.value = '';
    chosenComputeHost = false;
    location.hash = '#activity';
    announce('Creation started');
  } catch (error) {
    $('create-error').textContent = error.message;
    $('create-error').hidden = false;
  } finally {
    submittingCreate = false;
    syncProvision();
  }
});

let relaySettingsKey;

async function refreshRelayHost() {
  const status = $('relay-host-status');
  try {
    relayHost = await api('/api/relay-host');
    relayHostError = false;
    status.textContent = relayHost.target
      ? `Saved relay host ${relayHost.public_address || relayHost.target} (${relayHost.target}${relayHost.port && relayHost.port !== 22 ? `:${relayHost.port}` : ''})`
      : 'No public relay host saved.';
    $('check-relay-host').hidden = !relayHost.target;
  } catch (error) {
    relayHostError = true;
    status.textContent = error.message;
    $('check-relay-host').hidden = true;
  }
  if (!$('create').hidden) syncProvision();
  if (networkDialog.open) syncNetwork(existingNetwork, editingNetwork.name, editingNetwork);
  if (!relayHostError && !$('settings').hidden) populateRelaySettings();
}

function showRelayError(message) {
  $('relay-host-error').textContent = message;
  $('relay-host-error').hidden = !message;
}

function populateRelaySettings() {
  const key = JSON.stringify(relayHost);
  if (relaySettingsKey === key) return;
  relaySettingsKey = key;
  showRelayError('');
  relayHostForm.elements.target.value = relayHost.target || '';
  relayHostForm.elements.port.value = relayHost.port && relayHost.port !== 22 ? relayHost.port : '';
  relayHostForm.elements.public_address.value = relayHost.public_address || '';
  relayHostForm.elements.traefik_network.value = relayHost.traefik_network || '';
  relayHostForm.elements.identity.value = relayHost.identity || '';
  relayHostForm.elements.use_sudo.checked = Boolean(relayHost.use_sudo);
}

relayHostForm.addEventListener('submit', async event => {
  event.preventDefault();
  const {target, port, public_address, traefik_network, identity, use_sudo} = relayHostForm.elements;
  const button = relayHostForm.querySelector('[type=submit]');
  button.disabled = true;
  showRelayError('');
  $('relay-check-status').hidden = true;
  try {
    await post('/api/relay-host', {
      target: target.value.trim(),
      port: Number(port.value) || 22,
      public_address: public_address.value.trim(),
      traefik_network: traefik_network.value.trim(),
      identity: identity.value.trim(),
      use_sudo: use_sudo.checked,
    });
    relaySettingsKey = undefined;
    announce('Public relay host saved');
    await refreshRelayHost();
  } catch (error) { showRelayError(error.message); }
  finally { button.disabled = false; }
});

$('check-relay-host').addEventListener('click', async ({currentTarget}) => {
  currentTarget.disabled = true;
  showRelayError('');
  const status = $('relay-check-status');
  status.textContent = 'Checking SSH and Docker on the relay host…';
  status.hidden = false;
  try {
    const report = await post('/api/relay-host/check', {});
    if (report.ready) {
      const parts = [`Docker ${report.docker_version || 'ready'}`, `Public address ${report.public_address}`];
      if (report.traefik_network) parts.push(`Traefik network: ${report.traefik_network}`);
      status.textContent = `Ready · ${parts.join(' · ')}`;
    } else {
      const issues = Object.entries(report.checks || {}).filter(([, v]) => v !== 'ok').map(([k, v]) => `${k}: ${v}`);
      status.textContent = `Needs setup · ${issues.join(' · ')}`;
    }
  } catch (error) {
    status.hidden = true;
    showRelayError(error.message);
  } finally { currentTarget.disabled = false; }
});

const sshKeysForm = $('ssh-keys-form');

function syncGuestSSHKey() {
  const fields = createForm.elements;
  const file = fields.ssh_key.value === ':file';
  $('ssh-public-key-file').hidden = !file;
  fields.public_key.disabled = !file;
  fields.public_key.required = file;
}

function refreshSSHKeyOptions(keys) {
  const select = createForm.elements.ssh_key;
  const selected = select.value;
  select.replaceChildren(option('', 'Generate a new key'));
  for (const key of keys) select.append(option(key.name, key.name));
  select.append(option(':file', 'Use a public key file'));
  if ([...select.options].some(item => item.value === selected)) select.value = selected;
  syncGuestSSHKey();
  const list = $('saved-ssh-keys');
  list.replaceChildren();
  list.hidden = !keys.length;
  for (const key of keys) {
    const row = el('li');
    row.append(el('strong', key.name), el('code', key.fingerprint));
    list.append(row);
  }
}

async function refreshSSHKeys() {
  try { refreshSSHKeyOptions(await api('/api/ssh-keys')); }
  catch (error) {
    const message = $('ssh-keys-error');
    message.textContent = error.message;
    message.hidden = false;
  }
}

createForm.elements.ssh_key.addEventListener('change', syncGuestSSHKey);
sshKeysForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = sshKeysForm.querySelector('button');
  const message = $('ssh-keys-error');
  button.disabled = true;
  message.hidden = true;
  const fields = new FormData(sshKeysForm);
  try {
    await post('/api/ssh-keys', {name: fields.get('name').trim(), public_key: fields.get('public_key').trim()});
    sshKeysForm.reset();
    await refreshSSHKeys();
    announce('Public key saved');
  } catch (error) {
    message.textContent = error.message;
    message.hidden = false;
  } finally { button.disabled = false; }
});

const cloudInitForm = $('cloud-init-form');
let loadedCloudInit;

function showCloudInitError(message = '') {
  $('cloud-init-error').textContent = message;
  $('cloud-init-error').hidden = !message;
}

function renderCloudInit(settings) {
  loadedCloudInit = settings.config;
  cloudInitForm.elements.config.value = settings.config;
  cloudInitForm.elements.config.disabled = false;
  $('cloud-init-reset').disabled = false;
  $('cloud-init-save').disabled = false;
}

async function refreshCloudInit() {
  try {
    const settings = await api('/api/cloud-init');
    if (loadedCloudInit === undefined || cloudInitForm.elements.config.value === loadedCloudInit) {
      renderCloudInit(settings);
    }
  } catch (error) { showCloudInitError(error.message); }
}

async function changeCloudInit(reset) {
  const save = $('cloud-init-save');
  const resetButton = $('cloud-init-reset');
  save.disabled = resetButton.disabled = true;
  showCloudInitError();
  try {
    renderCloudInit(await post('/api/cloud-init', {config: cloudInitForm.elements.config.value, reset}));
    announce(reset ? 'Default cloud-init restored' : 'VM defaults saved');
  } catch (error) {
    showCloudInitError(error.message);
  } finally { save.disabled = resetButton.disabled = false; }
}

cloudInitForm.addEventListener('submit', event => {
  event.preventDefault();
  void changeCloudInit(false);
});
$('cloud-init-reset').addEventListener('click', () => void changeCloudInit(true));

let dnsSettingsLoaded = false;
let dnsDraftKey;
let zoneSearch = 0;

async function refreshDNSProfiles(preferred) {
  try {
    dnsProfiles = await api('/api/dns-profiles');
    renderDNSSettings(preferred);
    updateDNSChoices(provisionNetwork);
    if (!$('create').hidden) syncProvision();
    if (networkDialog.open) {
      updateDNSChoices(existingNetwork);
      syncNetwork(existingNetwork, editingNetwork.name, editingNetwork);
    }
  } catch (error) { showDNSError(error.message); }
}

function showDNSError(message) {
  $('dns-profile-error').textContent = message;
  $('dns-profile-error').hidden = !message;
}

function renderDNSSettings(preferred) {
  const fields = dnsProfileForm.elements;
  const previous = preferred ?? fields.saved_zone.value;
  fields.saved_zone.replaceChildren(option('', 'Add a zone'));
  for (const profile of dnsProfiles) {
    fields.saved_zone.append(option(profile.name, `${profile.zone} · ${dnsProviderLabels[profile.provider]}`));
  }
  $('dns-saved-zone').hidden = !dnsProfiles.length;
  fields.saved_zone.value = !dnsSettingsLoaded ? (preferred ?? dnsProfiles[0]?.name ?? '') : previous;
  dnsSettingsLoaded = true;
  editingDNSProfile = dnsProfiles.find(profile => profile.name === fields.saved_zone.value);
  fields.provider.disabled = !!editingDNSProfile;
  if (editingDNSProfile) fields.provider.value = editingDNSProfile.provider;
  syncDNSProfileForm();
}

function clearZoneChoices() {
  zoneSearch++;
  discoveredZones = [];
  $('dns-zone-choices').hidden = true;
  dnsProfileForm.elements.zone_choice.replaceChildren();
}

function syncDNSProfileForm() {
  const fields = dnsProfileForm.elements;
  const provider = fields.provider.value;
  const key = `${provider}/${editingDNSProfile?.name || ''}`;
  if (dnsDraftKey !== key) {
    dnsDraftKey = key;
    for (const input of $('dns-credentials').querySelectorAll('input')) input.value = '';
    clearZoneChoices();
    $('dns-manual-zone').open = false;
    showDNSError('');
  }
  $('dns-credentials').hidden = $('dns-save-actions').hidden = !provider;
  $('dns-zone-picker').hidden = !!editingDNSProfile;
  const aws = provider === 'route53';
  $('aws-dns-fields').hidden = !aws;
  for (const input of $('aws-dns-fields').querySelectorAll('input')) input.disabled = !aws;
  fields.AWS_ACCESS_KEY_ID.required = fields.AWS_SECRET_ACCESS_KEY.required = aws;
  $('dns-token-field').hidden = aws || !provider;
  fields.token.disabled = aws || !provider;
  fields.token.required = !fields.token.disabled;
}

function dnsCredentials() {
  const provider = dnsProfileForm.elements.provider.value;
  const values = new FormData(dnsProfileForm);
  const credentials = {};
  if (provider === 'route53') {
    for (const [name, value] of values) {
      if (name.startsWith('AWS_') && value.trim()) credentials[name] = value.trim();
    }
  } else credentials[provider === 'cloudflare' ? 'CF_DNS_API_TOKEN' : 'DO_AUTH_TOKEN'] = values.get('token').trim();
  return {provider, credentials};
}

dnsProfileForm.elements.saved_zone.addEventListener('change', () => renderDNSSettings());
dnsProfileForm.elements.provider.addEventListener('change', syncDNSProfileForm);
for (const input of $('aws-dns-fields').querySelectorAll('input')) input.addEventListener('input', clearZoneChoices);
dnsProfileForm.elements.token.addEventListener('input', clearZoneChoices);
$('find-dns-zones').addEventListener('click', async () => {
  if (!dnsProfileForm.reportValidity()) return;
  const button = $('find-dns-zones');
  const request = ++zoneSearch;
  button.disabled = true;
  showDNSError('');
  try {
    const zones = await post('/api/dns-zones', dnsCredentials());
    if (request !== zoneSearch) return;
    discoveredZones = zones;
    const select = dnsProfileForm.elements.zone_choice;
    select.replaceChildren(option('', 'Choose a zone'));
    for (const [index, zone] of zones.entries()) {
      const duplicate = zones.filter(item => item.name === zone.name).length > 1;
      select.append(option(index, duplicate ? `${zone.name} · ${zone.id}` : zone.name));
    }
    $('dns-zone-choices').hidden = !zones.length;
    if (zones.length === 1) select.value = '0';
    if (!zones.length) throw new Error('No public DNS zones found for these credentials.');
  } catch (error) {
    if (request === zoneSearch) {
      showDNSError(error.message);
      $('dns-manual-zone').open = true;
    }
  } finally { button.disabled = false; }
});
dnsProfileForm.addEventListener('submit', async event => {
  event.preventDefault();
  const input = dnsCredentials();
  const choice = dnsProfileForm.elements.zone_choice.value;
  const selectedZone = choice !== '' ? discoveredZones[Number(choice)] : null;
  const zone = editingDNSProfile?.zone || selectedZone?.name || dnsProfileForm.elements.zone.value.trim();
  if (input.provider === 'route53' && selectedZone?.id) input.credentials.AWS_HOSTED_ZONE_ID = selectedZone.id;
  const button = dnsProfileForm.querySelector('[type=submit]');
  button.disabled = true;
  showDNSError('');
  try {
    if (!zone) throw new Error('Find and choose a DNS zone, or enter its name.');
    const saved = await post('/api/dns-profiles', {...input, zone, name: editingDNSProfile?.name || ''});
    dnsDraftKey = undefined;
    await refreshDNSProfiles(saved.name);
    announce('DNS credentials saved');
  } catch (error) { showDNSError(error.message); }
  finally { button.disabled = false; }
});

for (const container of [provisionNetwork, existingNetwork]) {
  container.append($('network-template').content.cloneNode(true));
  for (const link of container.querySelectorAll('a[href="#settings/dns"]')) {
    link.addEventListener('click', () => container.closest('dialog')?.close());
  }
}
createForm.elements.host.addEventListener('change', () => {
  chosenComputeHost = true;
  void loadGuestOptions();
});
for (const name of ['mode', 'network_relay', 'network_dns', 'network_root', 'network_wildcard', 'network_validation']) {
  createForm.elements[name].addEventListener('change', syncProvision);
}
for (const name of ['name', 'network_tenant', 'network_custom', 'disk', 'provision_luks_file']) {
  createForm.elements[name].addEventListener('input', syncProvision);
}

async function editNetwork(vm, focusRelay = false) {
  await Promise.all([refreshDNSProfiles(), refreshNetworking(), refreshRelayHost()]);
  editingNetwork = vm;
  networkForm.reset();
  $('network-error').hidden = true;
  $('network-machine').textContent = `${vm.host}/${vm.name}`;
  const binding = networkDomains.find(item => belongsToVM(item, vm));
  const base = binding?.domain || vm.domain || '';
  const profile = dnsProfiles.find(item => item.name === binding?.dns_profile);
  const fields = networkForm.elements;
  fields.network_relay.checked = pendingNetwork?.vm.id === vm.id ? pendingNetwork.relay : !!vm.rathole_server;
  updateDNSChoices(existingNetwork, profile?.name || (base ? manualZone : ''), binding?.validation_dns_profile);
  if (profile && base) {
    fields.network_root.checked = base === profile.zone;
    fields.network_tenant.value = base === profile.zone ? '' : base.slice(0, -profile.zone.length - 1);
  } else fields.network_custom.value = base;
  fields.network_contact.value = binding?.acme_email || '';
  fields.network_wildcard.checked = !!binding?.acme_email;
  const notice = $('network-notice');
  notice.hidden = true;
  notice.textContent = '';
  networkForm.querySelector('[type=submit]').hidden = false;
  syncNetwork(existingNetwork, vm.name, vm);
  networkForm.querySelector('[type=submit]').disabled = !!pendingNetwork;
  networkDialog.showModal();
  if (focusRelay && !fields.network_relay.disabled) fields.network_relay.focus();
}

$('edit-network').addEventListener('click', () => { detailDialog.close(); void editNetwork(detailVM); });
$('setup-public-ssh').addEventListener('click', () => {
  if (busy) return;
  detailDialog.close();
  void editNetwork(detailVM, true);
});
for (const field of ['network_relay', 'network_dns', 'network_root', 'network_wildcard', 'network_validation', 'network_tenant', 'network_custom']) {
  networkForm.elements[field].addEventListener(['network_tenant', 'network_custom'].includes(field) ? 'input' : 'change', () => {
    syncNetwork(existingNetwork, editingNetwork.name, editingNetwork);
  });
}
networkForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (pendingNetwork) return;
  const vm = editingNetwork;
  const button = networkForm.querySelector('[type=submit]');
  button.disabled = true;
  $('network-error').hidden = true;
  try {
    const network = networkPayload(existingNetwork, vm.name);
    const activity = await submitVMAction({action: 'network', host: vm.host, name: vm.name, vm_id: vm.id, network});
    pendingNetwork = {id: activity.id, vm, relay: network.relay};
    button.textContent = 'Saving…';
    announce('Updating VM networking');
    const check = () => api('/api/activity').then(state => {
      if (connected) updateNetworkSave(state);
      else showActivity(state);
    }).catch(() => {});
    await check();
    if (pendingNetwork) networkPoll = setInterval(() => { if (!connected) void check(); }, 1000);
  } catch (error) {
    $('network-error').textContent = error.message;
    $('network-error').hidden = false;
    button.disabled = false;
  }
});

function updateNetworkSave(activity) {
  if (!pendingNetwork || activity.status === 'running' || activity.id < pendingNetwork.id) return;
  const {id, vm} = pendingNetwork;
  pendingNetwork = null;
  clearInterval(networkPoll);
  const button = networkForm.querySelector('[type=submit]');
  button.disabled = false;
  button.textContent = 'Save networking';
  const isEditingVM = networkDialog.open && editingNetwork.id === vm.id;
  if (activity.id === id && activity.status === 'succeeded') {
    if (isEditingVM) networkDialog.close();
    announce('VM networking saved');
    void refreshInventory();
    void refreshNetworking();
    return;
  }
  const failure = activity.id === id && activity.output?.split('\n').reverse().find(line => line.startsWith('vm-studio: '));
  const message = failure ? failure.slice('vm-studio: '.length) : 'Open Activity to see the networking result.';
  if (isEditingVM) {
    $('network-error').textContent = message;
    $('network-error').hidden = false;
  } else announce(message);
}

function renderCLIWork(work) {
  const list = $('cli-work');
  list.hidden = work.length === 0;
  if (!work.length) return;
  const title = el('h3', 'Terminal activity');
  const rows = work.slice(0, 5).map(item => {
    const row = el('div', '', 'cli-work-row');
    row.append(el('span', item.target ? `${item.label} · ${item.target}` : item.label),
      el('span', {running: 'Running', succeeded: 'Completed', failed: 'Failed', interrupted: 'Interrupted'}[item.status],
        `pill status-${item.status}`));
    return row;
  });
  list.replaceChildren(title, ...rows);
}

function connectLiveUpdates() {
  const socket = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/live`);
  let previous;
  socket.onmessage = event => {
    const {activity, cli, revision} = JSON.parse(event.data);
    connected = true;
    $('live-label').textContent = 'Live updates';
    $('live-status').classList.add('is-live');
    showActivity(activity);
    renderCLIWork(cli || []);
    if (!previous || previous.vms !== revision.vms) {
      void refreshInventory();
      void refreshNetworking();
    }
    if (!previous || previous.hosts !== revision.hosts) {
      hostBackends.clear();
      if (!$('settings').hidden) void refreshHosts();
      if (!$('settings').hidden || !$('create').hidden || networkDialog.open) void refreshRelayHost();
      if (!$('create').hidden) void populateComputeHosts();
    }
    if (!previous || previous.dns !== revision.dns) {
      if (!$('settings').hidden || !$('create').hidden || networkDialog.open) void refreshDNSProfiles();
      if (previous?.vms === revision.vms) void refreshNetworking();
    }
    if ((!previous || previous.vm_defaults !== revision.vm_defaults) && !$('settings').hidden) {
      void refreshCloudInit();
    }
    if ((!previous || previous.ssh_keys !== revision.ssh_keys) && (!$('settings').hidden || !$('create').hidden)) {
      void refreshSSHKeys();
    }
    if (previous && previous.admins !== revision.admins && !$('settings').hidden) void refreshAdmins();
    previous = revision;
  };
  socket.onclose = () => {
    connected = false;
    $('live-label').textContent = 'Reconnecting';
    $('live-status').classList.remove('is-live');
    // A closed socket may mean the session ended; api() then opens the sign-in page.
    if (consoleMode === 'google') void api('/api/session').catch(() => {});
    setTimeout(connectLiveUpdates, 1000);
  };
  socket.onerror = () => socket.close();
}

const adminsForm = $('admins-form');

function showAdminsError(message = '') {
  $('admins-error').textContent = message;
  $('admins-error').hidden = !message;
}

function renderAdmins({admins}) {
  const list = $('admin-list');
  list.replaceChildren();
  for (const admin of admins) {
    const row = el('li');
    const about = el('div');
    const added = admin.created_at ? new Date(admin.created_at).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : '';
    const source = admin.added_by === 'ALLOWED_ADMINS' ? 'Added from ALLOWED_ADMINS' : admin.added_by && `Added by ${admin.added_by}`;
    about.append(el('strong', admin.email), el('small', [source, added].filter(Boolean).join(' · ')));
    row.append(about);
    if (admin.email.toLowerCase() === signedInEmail.toLowerCase()) {
      row.append(el('span', 'You', 'pill'));
    } else {
      const remove = el('button', 'Remove', 'secondary wipe');
      remove.type = 'button';
      remove.disabled = admins.length < 2;
      remove.addEventListener('click', () => removeAdmin(admin.email, remove));
      row.append(remove);
    }
    list.append(row);
  }
}

async function refreshAdmins() {
  if (consoleMode !== 'google') return;
  try { renderAdmins(await api('/api/admins')); }
  catch (error) { showAdminsError(error.message); }
}

async function removeAdmin(email, button) {
  if (!confirm(`Remove ${email} from admins? They lose access to this console at once.`)) return;
  button.disabled = true;
  showAdminsError();
  try {
    renderAdmins(await post('/api/admins/remove', {email}));
    announce('Admin removed');
  } catch (error) {
    showAdminsError(error.message);
    button.disabled = false;
  }
}

adminsForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = adminsForm.querySelector('button[type="submit"]');
  button.disabled = true;
  showAdminsError();
  try {
    renderAdmins(await post('/api/admins', {email: adminsForm.elements.email.value.trim()}));
    adminsForm.reset();
    announce('Admin added');
  } catch (error) { showAdminsError(error.message); }
  finally { button.disabled = false; }
});

const importForm = $('import-form');
importForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = importForm.querySelector('button[type="submit"]');
  const error = $('import-error');
  const result = $('import-result');
  const file = importForm.elements.bundle.files[0];
  error.hidden = true;
  result.hidden = true;
  if (!file) return;
  button.disabled = true;
  try {
    const summary = await api('/api/import', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: await file.text()});
    const names = list => (list || []).length ? ` (${list.join(', ')})` : '';
    result.textContent = `Imported ${(summary.hosts || []).length} hosts${names(summary.hosts)}, ` +
      `${summary.ssh_identities || 0} SSH keys, ${summary.guest_keys || 0} guest keys, ` +
      `${(summary.dns_profiles || []).length} DNS profiles, ${(summary.relays || []).length} relays.`;
    result.hidden = false;
    importForm.reset();
    announce('Data imported');
  } catch (failure) {
    error.textContent = failure.message;
    error.hidden = false;
  } finally { button.disabled = false; }
});

$('sign-out').addEventListener('click', async () => {
  $('sign-out').disabled = true;
  try {
    await post('/auth/logout', {});
    location.assign('/signin');
  } catch (error) {
    $('sign-out').disabled = false;
    announce(error.message);
  }
});

async function loadSession() {
  try {
    const session = await api('/api/session');
    consoleMode = session.mode;
    signedInEmail = session.email || '';
  } catch {
    if (signingIn) return;
    consoleMode = 'local';
  }
  $('dev-plate').hidden = consoleMode !== 'local';
  $('account').hidden = consoleMode !== 'google';
  $('account-email').textContent = signedInEmail;
  $('settings-admins').hidden = consoleMode !== 'google';
  if (!$('settings').hidden) void refreshAdmins();
}

void loadSession();
page();
void refreshInventory();
connectLiveUpdates();

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  });
}

const form=document.querySelector('#scan-form');
const input=document.querySelector('#url-input');
const scanBtn=document.querySelector('#scan-btn');
const clearBtn=document.querySelector('#clear-btn');
const errorBox=document.querySelector('#error');
const result=document.querySelector('#result');
const clock=document.querySelector('#clock');

function tick(){clock.textContent=new Date().toISOString().slice(11,19)+' UTC'}
tick();setInterval(tick,1000);
input.addEventListener('input',()=>clearBtn.style.display=input.value?'block':'none');
clearBtn.addEventListener('click',()=>{input.value='';clearBtn.style.display='none';input.focus()});
document.querySelector('#copy-btn').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(document.querySelector('#scanned-url').textContent);document.querySelector('#copy-btn').textContent='✓';setTimeout(()=>document.querySelector('#copy-btn').textContent='▢',1200)}catch{}});

function normalizeUrl(raw){let value=raw.trim();if(!/^https?:\/\//i.test(value))value='https://'+value;const url=new URL(value);if(!['http:','https:'].includes(url.protocol)||!url.hostname.includes('.')||url.hostname.startsWith('.')||url.hostname.endsWith('.'))throw new Error('Masukkan URL yang valid, misalnya example.com.');return url}
function localHeuristics(url){const reasons=[];const host=url.hostname.toLowerCase();const full=url.href.toLowerCase();if(url.protocol!=='https:')reasons.push('Koneksi tidak menggunakan HTTPS.');if(/\b(login|verify|account|secure|wallet|update|signin|password|banking)\b/.test(full))reasons.push('URL memuat kata yang sering dipakai dalam umpan phishing.');if(/@/.test(url.href))reasons.push('URL menggunakan karakter @ yang dapat menyamarkan alamat tujuan.');if(host.split('.').length>4)reasons.push('Subdomain bertingkat dapat menyamarkan domain tujuan.');if(host.startsWith('xn--')||host.includes('.xn--'))reasons.push('Domain menggunakan karakter internasional yang dapat menyerupai karakter lain.');if(/\d{1,3}(\.\d{1,3}){3}/.test(host))reasons.push('Alamat tujuan berupa IP, bukan nama domain.');if((url.pathname+url.search).length>120)reasons.push('URL memiliki path atau parameter yang sangat panjang.');if(!reasons.length)reasons.push('Tidak ditemukan pola URL berisiko dari pemeriksaan lokal.');return reasons}
function render(data,url){const status=(data.status||'Suspicious').toLowerCase();const card=document.querySelector('#status-card');card.className='status-card '+(status==='malicious'?'danger':status==='safe'?'':'warn');document.querySelector('#status-symbol').textContent=status==='malicious'?'!':status==='safe'?'✓':'?';document.querySelector('#status-label').textContent=status==='malicious'?'BERBAHAYA':status==='safe'?'AMAN':'MENCURIGAKAN';document.querySelector('#status-detail').textContent=status==='malicious'?'URL ini terindikasi berbahaya. Hindari membuka tautan.':status==='safe'?'Tidak ditemukan indikasi ancaman pada sumber pemeriksaan.':'Perlu ditinjau lebih lanjut sebelum dibuka.';document.querySelector('#confidence').textContent=data.confidence||'—';document.querySelector('#scanned-url').textContent=data.url||url.href;document.querySelector('#scan-time').textContent=new Date().toLocaleTimeString('id-ID',{hour12:false});document.querySelector('#source-label').textContent=data.source==='google_safe_browsing'?'GOOGLE SAFE BROWSING + LOCAL ANALYSIS':'LOCAL HEURISTIC ANALYSIS';const reasons=data.reasons?.length?data.reasons:localHeuristics(url);document.querySelector('#finding-count').textContent=String(reasons.length).padStart(2,'0')+' ITEM';const list=document.querySelector('#reasons');list.replaceChildren(...reasons.map(reason=>{const li=document.createElement('li');const bullet=document.createElement('span');bullet.className='reason-bullet';bullet.textContent='›';const text=document.createElement('span');text.textContent=reason;li.append(bullet,text);return li}));result.classList.remove('hidden');result.scrollIntoView({behavior:'smooth',block:'nearest'})}
form.addEventListener('submit', async event => {
  event.preventDefault();
  errorBox.textContent = '';
  let url;
  try {
    url = normalizeUrl(input.value);
  } catch (err) {
    errorBox.textContent = err.message;
    return;
  }
  scanBtn.disabled = true;
  scanBtn.querySelector('.scan-label').textContent = 'SCANNING';
  scanBtn.querySelector('.arrow').textContent = '…';
  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url.href }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Scanner belum merespons.');
    render(data, url);
  } catch (err) {
    result.classList.add('hidden');
    errorBox.textContent = `${err.message} Tidak ada hasil aman yang bisa dipastikan.`;
  } finally {
    scanBtn.disabled = false;
    scanBtn.querySelector('.scan-label').textContent = 'ANALYZE URL';
    scanBtn.querySelector('.arrow').textContent = '↗';
  }
});

"""Static assets of the office console: one stylesheet and one script, served from /console/static/.

Colours, radii and shadows follow the CRM design tokens (legatto-app src/index.css:
primary #1e3a8a navy, brand #E5114D focus ring, cool grey canvas, white cards).
The script only improves the pages (busy buttons, idle logout, reveal/copy,
automatic download); every form still works without it. CSP allows scripts
and fetch from 'self' only, so nothing here is inline.
"""

from __future__ import annotations

CSS = """
:root{--bg:hsl(220 20% 97.5%);--fg:hsl(222 20% 14%);--card:#fff;--muted:hsl(220 9% 44%);--border:hsl(220 14% 90%);
--input:hsl(220 13% 84%);--primary:hsl(224 64% 33%);--primary-end:hsl(224 64% 24%);--primary-soft:hsl(224 64% 96%);
--brand:hsl(343 87% 48%);--secondary:hsl(220 16% 94.5%);--sidebar:hsl(220 18% 96%);--sidebar-accent:hsl(220 16% 90.5%);
--sidebar-border:hsl(220 14% 89%);--ok:hsl(142 72% 29%);--ok-bg:hsl(138 76% 97%);--warn:hsl(32 95% 36%);
--warn-bg:hsl(48 100% 96%);--bad:hsl(0 72% 47%);--bad-bg:hsl(0 86% 97%);--radius:8px;--radius-lg:12px;
--shadow:0 1px 2px 0 hsl(220 20% 20% / .04),0 1px 3px 0 hsl(220 20% 20% / .06);
--shadow-pop:0 4px 8px -2px hsl(220 20% 20% / .08),0 12px 32px -8px hsl(220 20% 20% / .16)}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font:14px/1.55 "Inter Variable",Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
color:var(--fg);background:var(--bg);-webkit-font-smoothing:antialiased}
a{color:var(--primary);text-underline-offset:2px}
h1{font-size:1.5rem;line-height:1.25;font-weight:650;letter-spacing:-.01em;margin:0}
h2{font-size:1.05rem;font-weight:600;margin:0 0 .6rem}
h3{font-size:.95rem;font-weight:600;margin:1.1rem 0 .4rem}
p{margin:0 0 .75rem}p:last-child{margin-bottom:0}
ul,ol{margin:0 0 .75rem;padding-left:1.25rem}li{margin:.2rem 0}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88em;word-break:break-all}
.muted,.hint{color:var(--muted)}.hint{font-size:.86rem}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0}
svg.i{width:18px;height:18px;flex:none;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}

/* layout */
.shell{display:flex;min-height:100vh}
.sidebar{width:256px;flex:none;background:var(--sidebar);border-right:1px solid var(--sidebar-border);display:flex;
flex-direction:column;position:sticky;top:0;height:100vh;overflow-y:auto}
.brand{display:flex;align-items:center;gap:.65rem;padding:1.1rem 1rem .9rem;color:var(--fg);text-decoration:none}
.logo{width:32px;height:32px;border-radius:9px;background:linear-gradient(135deg,var(--primary),var(--primary-end));
color:#fff;display:grid;place-items:center;font-weight:700;font-size:15px;flex:none}
.brand b{display:block;font-weight:650;line-height:1.2}.brand small{display:block;color:var(--muted);font-size:12px;
line-height:1.3;max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.nav{display:flex;flex-direction:column;gap:1px;padding:.25rem .6rem 1rem}
.nav .group{font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);
padding:.9rem .6rem .3rem}
.nav a{display:flex;align-items:center;gap:.6rem;min-height:36px;padding:.4rem .6rem;border-radius:var(--radius);
color:hsl(222 16% 26%);text-decoration:none;font-weight:500}
.nav a:hover{background:var(--sidebar-accent)}
.nav a.active{background:var(--card);color:var(--primary);box-shadow:var(--shadow)}
.nav a.alarm{color:var(--bad)}.nav a.alarm.active{color:var(--bad)}
.nav .dot{margin-left:auto;width:8px;height:8px;border-radius:50%;background:var(--warn)}
.sidebar-foot{margin-top:auto;padding:.85rem;border-top:1px solid var(--sidebar-border);display:flex;flex-direction:column;gap:.5rem}
.who{display:flex;align-items:center;gap:.55rem;min-width:0}
.avatar{width:30px;height:30px;border-radius:50%;background:var(--primary-soft);color:var(--primary);display:grid;
place-items:center;font-weight:650;font-size:12px;flex:none}
.who span{min-width:0;font-size:13px;line-height:1.3}.who b{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.who small{color:var(--muted)}
.content{flex:1;min-width:0;display:flex;flex-direction:column}
main{width:100%;max-width:1040px;margin:0 auto;padding:2rem 2rem 4rem}
.page-head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:.75rem 1rem;margin:0 0 1.5rem}
.page-head p{margin:.35rem 0 0;color:var(--muted);max-width:46rem}
.mobilebar{display:none}
#nav-toggle{position:absolute;opacity:0;pointer-events:none}
.scrim{display:none}
.single{min-height:100vh;display:flex;align-items:flex-start;justify-content:center;padding:6vh 1rem 3rem}
.single .box{width:100%;max-width:440px}.single .box.wide{max-width:640px}
.single .brand{justify-content:center;padding:0 0 1.25rem}
.single h1{text-align:center;margin-bottom:1.25rem;font-size:1.35rem}

/* surfaces */
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius-lg);padding:1.25rem 1.35rem;
margin:0 0 1rem;box-shadow:var(--shadow)}
.card.danger-zone{border-color:hsl(0 72% 85%)}
a.card{display:block;color:inherit;text-decoration:none;transition:box-shadow .15s ease}
a.card:hover{box-shadow:0 2px 4px -1px hsl(220 20% 20% / .06),0 6px 16px -4px hsl(220 20% 20% / .1)}
a.card h2{display:flex;align-items:center;gap:.5rem;color:var(--primary)}
.card-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem;margin:0 0 .75rem}
.card-head h2{margin:0}
.section-title{font-size:.8rem;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);margin:1.75rem 0 .6rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:1rem;margin:0 0 1rem}.grid .card{margin:0}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem}
.stat h2{display:flex;align-items:center;justify-content:space-between;gap:.5rem;font-size:.95rem}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem;margin:0 0 .5rem}
dl.kv dt{color:var(--muted)}dl.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
.badge{display:inline-flex;align-items:center;gap:.3rem;padding:.08rem .55rem;border-radius:99px;font-size:12px;
font-weight:600;line-height:1.6;white-space:nowrap;background:var(--secondary);color:var(--muted)}
.badge.ok{background:var(--ok-bg);color:var(--ok)}.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.bad{background:var(--bad-bg);color:var(--bad)}.badge.info{background:var(--primary-soft);color:var(--primary)}
.flash{display:flex;gap:.65rem;align-items:flex-start;padding:.8rem 1rem;border-radius:var(--radius);margin:0 0 1rem;
border:1px solid;font-size:.95em}
.flash svg.i{margin-top:1px}
.flash.error{color:hsl(0 70% 35%);background:var(--bad-bg);border-color:hsl(0 80% 88%)}
.flash.info{color:hsl(224 60% 28%);background:var(--primary-soft);border-color:hsl(224 60% 88%)}
.flash.ok{color:hsl(142 70% 22%);background:var(--ok-bg);border-color:hsl(142 60% 85%)}
.flash.warn{color:hsl(32 90% 28%);background:var(--warn-bg);border-color:hsl(40 90% 80%)}
.banner{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;justify-content:space-between;padding:.7rem 2rem;
background:var(--bad);color:#fff;font-weight:500}
.banner a{color:#fff;font-weight:600}

/* forms and buttons */
form{margin:0}
.field{margin:0 0 .9rem;max-width:34rem}
label{display:block;margin:0 0 .3rem;font-weight:500;font-size:.92rem}
.field .hint{margin:.3rem 0 0}
input[type=text],input[type=password],input[type=email],input[type=tel],input[type=number],input[type=datetime-local],
select,textarea{display:block;width:100%;min-height:2.4rem;padding:.45rem .7rem;border:1px solid var(--input);
border-radius:var(--radius);background:#fff;color:var(--fg);font:inherit}
textarea{min-height:6rem;resize:vertical}
input:focus-visible,select:focus-visible,textarea:focus-visible,button:focus-visible,.btn:focus-visible,a:focus-visible,
summary:focus-visible{outline:2px solid var(--brand);outline-offset:2px}
input.totp{width:8.5rem;letter-spacing:.3em;font-variant-numeric:tabular-nums;text-align:center;font-size:1.05rem}
.check{display:flex;gap:.6rem;align-items:flex-start;font-weight:500;margin:.25rem 0 1rem;max-width:40rem}
.check input{width:18px;height:18px;margin:.15rem 0 0;flex:none;accent-color:var(--primary)}
fieldset.providers{border:0;padding:0;margin:.6rem 0 0;min-width:0}
fieldset.providers legend{padding:0;margin-bottom:.4rem;font-size:.85rem;color:var(--muted)}
fieldset.providers .check{margin:.2rem 0 .5rem}
.actions{display:flex;flex-wrap:wrap;align-items:flex-end;gap:.65rem;margin-top:1rem}
.actions .field{margin:0}
.totp-field label{font-size:.82rem;color:var(--muted)}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:.45rem;min-height:2.4rem;padding:.45rem 1rem;
border-radius:var(--radius);border:1px solid transparent;background:var(--primary);color:#fff;font:inherit;
font-weight:550;line-height:1.2;cursor:pointer;text-decoration:none;white-space:nowrap}
button:hover,.btn:hover{background:var(--primary-end)}
.secondary{background:#fff;color:var(--fg);border-color:var(--input)}
.secondary:hover{background:var(--secondary)}
.danger{background:var(--bad);color:#fff}.danger:hover{background:hsl(0 72% 40%)}
.ghost{background:transparent;color:var(--fg);border-color:transparent}.ghost:hover{background:var(--secondary)}
.small{min-height:2rem;padding:.3rem .7rem;font-size:.88rem}
.block{width:100%}
button[disabled],button[aria-busy=true]{opacity:.75;cursor:progress}
.spinner{display:inline-block;width:1em;height:1em;border:2px solid currentColor;border-right-color:transparent;
border-radius:50%;animation:spin .7s linear infinite;flex:none}
.spinner.lg{width:2rem;height:2rem;border-width:3px;color:var(--primary)}
@keyframes spin{to{transform:rotate(360deg)}}
.busy-note{color:var(--muted);font-size:.88rem;margin-top:.6rem}
.row-actions{display:flex;flex-wrap:wrap;gap:.4rem}
.row-actions form{display:inline-flex}

/* tables */
.table-wrap{background:#fff;border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow);
overflow-x:auto;margin:0 0 1rem}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.6rem .85rem;border-bottom:1px solid var(--border);vertical-align:top}
tr:last-child td{border-bottom:0}
th{font-size:12px;color:var(--muted);font-weight:600;background:hsl(220 20% 98.5%);white-space:nowrap}

/* secrets, QR, pre */
.secret{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:1.1rem;line-height:1.6;background:var(--warn-bg);
border:1px dashed hsl(40 80% 60%);padding:.75rem .9rem;border-radius:var(--radius);word-break:break-word;margin:0 0 .75rem}
.secret.words{font-size:1.15rem;word-spacing:.35em}
.secret.blurred{filter:blur(7px);user-select:none}
.secret-box{position:relative;margin:0 0 1.25rem}
.qr{display:inline-block;margin:.5rem 1.5rem .5rem 0;text-align:center;font-size:.86rem;color:var(--muted)}
.qr svg{width:220px;max-width:100%;height:auto;background:#fff;padding:6px;border-radius:6px;border:1px solid var(--border)}
pre{white-space:pre-wrap;background:hsl(220 20% 98.5%);border:1px solid var(--border);padding:.8rem;border-radius:var(--radius);
max-height:30rem;overflow:auto}

/* steppers */
.steps{display:flex;gap:.35rem;list-style:none;padding:0;margin:0 0 1.5rem;overflow-x:auto}
.steps li{margin:0;flex:1 1 0;min-width:7.5rem}
.steps li>a,.steps li>span{display:flex;align-items:center;gap:.5rem;padding:.55rem .65rem;border-radius:var(--radius);
font-size:.86rem;font-weight:500;color:var(--muted);text-decoration:none;border:1px solid var(--border);background:#fff;height:100%}
.steps .n{width:22px;height:22px;border-radius:50%;display:grid;place-items:center;font-size:12px;font-weight:650;
background:var(--secondary);color:var(--muted);flex:none}
.steps .done .n{background:var(--ok-bg);color:var(--ok)}
.steps .current>a,.steps .current>span{border-color:var(--primary);color:var(--primary);box-shadow:var(--shadow)}
.steps .current .n{background:var(--primary);color:#fff}
.toggle-row>form{flex:0 0 auto}.toggle-row>form:has(textarea){flex:1 1 100%}
.toggle-row>form .actions{margin-top:0}
.checklist{list-style:none;padding:0;margin:0 0 1rem}
.checklist li{display:flex;gap:.6rem;align-items:flex-start;padding:.55rem 0;border-bottom:1px solid var(--border)}
.checklist li:last-child{border-bottom:0}
.checklist .mark{width:22px;height:22px;border-radius:50%;display:grid;place-items:center;flex:none;font-size:13px;
font-weight:700;background:var(--secondary);color:var(--muted)}
.checklist .mark.ok{background:var(--ok-bg);color:var(--ok)}.checklist .mark.warn{background:var(--warn-bg);color:var(--warn)}
.toggle-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem 1rem;padding:.8rem 0;
border-bottom:1px solid var(--border)}
.toggle-row:last-child{border-bottom:0}.toggle-row .t{min-width:0;flex:1 1 18rem}.toggle-row p{margin:.15rem 0 0;color:var(--muted);font-size:.9rem}
.center{text-align:center}.center .spinner{margin:.5rem auto 1rem}
.consequences li{margin:.45rem 0}
.blackbox{background:hsl(222 25% 10%);color:hsl(220 14% 92%)}
.blackbox .brand{color:#fff}.blackbox .brand small{color:hsl(220 10% 65%)}
.blackbox .card{background:hsl(222 20% 14%);border-color:hsl(222 15% 24%);color:inherit}
.blackbox .muted{color:hsl(220 10% 65%)}
.idle-toast{position:fixed;left:50%;bottom:1.25rem;transform:translateX(-50%);z-index:80;display:flex;flex-wrap:wrap;gap:.6rem 1rem;
align-items:center;max-width:calc(100% - 2rem);background:hsl(222 20% 14%);color:#fff;padding:.75rem 1rem;
border-radius:var(--radius-lg);box-shadow:var(--shadow-pop)}
.idle-toast[hidden]{display:none}

/* mobile */
@media (max-width:900px){
.mobilebar{display:flex;align-items:center;gap:.5rem;position:sticky;top:0;z-index:40;background:rgba(255,255,255,.96);
border-bottom:1px solid var(--border);padding:.5rem .75rem;min-height:56px}
.mobilebar .brand{padding:0;flex:1;min-width:0}
.mobilebar .menu{display:inline-flex;align-items:center;justify-content:center;width:44px;height:44px;border-radius:var(--radius);cursor:pointer}
.mobilebar .menu:hover{background:var(--secondary)}
.sidebar{position:fixed;left:0;top:0;bottom:0;z-index:60;height:100%;width:min(84vw,300px);transform:translateX(-105%);
transition:transform .2s ease;box-shadow:var(--shadow-pop)}
#nav-toggle:checked~.shell .sidebar{transform:none}
#nav-toggle:checked~.shell .scrim{display:block;position:fixed;inset:0;z-index:55;background:hsl(222 30% 10% / .4)}
.nav a{min-height:44px}
main{padding:1.25rem 1rem 5rem}
.banner{padding:.7rem 1rem}
h1{font-size:1.3rem}
.card{padding:1rem;border-radius:var(--radius)}
}
@media (max-width:640px){
body{font-size:15px}
input[type=text],input[type=password],input[type=email],input[type=tel],input[type=number],input[type=datetime-local],
select,textarea{font-size:16px;min-height:2.75rem}
button,.btn{min-height:2.75rem}
.actions{flex-direction:column;align-items:stretch}
.actions button,.actions .btn{width:100%}
input.totp{width:100%}
.steps li{min-width:2.9rem;flex:0 0 auto}.steps .label{display:none}.steps .current .label{display:inline}
.steps .current{flex:1 0 auto}
dl.kv{grid-template-columns:1fr;gap:0}dl.kv dt{margin-top:.45rem;font-size:.85rem}
table.stack thead{display:none}
table.stack,table.stack tbody,table.stack tr,table.stack td{display:block;width:100%}
table.stack tr{padding:.6rem .85rem;border-bottom:1px solid var(--border)}
table.stack tr:last-child{border-bottom:0}
table.stack td{border:0;padding:.2rem 0;display:grid;grid-template-columns:7.5rem 1fr;gap:.6rem}
table.stack td::before{content:attr(data-label);color:var(--muted);font-size:.82rem;font-weight:500}
table.stack td.cell-actions{grid-template-columns:1fr;padding-top:.5rem}
table.stack td.cell-actions::before{display:none}
.single{padding:1.5rem 1rem}
}
@media (prefers-reduced-motion:reduce){.spinner{animation-duration:2s}.sidebar{transition:none}}

/* people (0.3.0): choices, to-do list, tiles, tabs, person rows, handover card */
.nav .dot.bad{background:var(--bad)}
.bad-text{color:var(--bad)}
a.card.danger-link{border-color:hsl(0 72% 85%)}a.card.danger-link h2{color:var(--bad)}
.choices{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.75rem;margin:0 0 1rem}
.choices.c2{grid-template-columns:repeat(2,minmax(0,1fr))}
.choice{display:flex;gap:.8rem;align-items:flex-start;padding:1rem;border:1px solid var(--input);border-radius:var(--radius-lg);
background:#fff;cursor:pointer;font-weight:400;margin:0;font-size:.95rem}
.choice>input{margin:.55rem 0 0;width:18px;height:18px;flex:none;accent-color:var(--primary)}
.choice:has(>input:checked){border-color:var(--primary);box-shadow:0 0 0 1px var(--primary);background:var(--primary-soft)}
.choice .ci{width:42px;height:42px;border-radius:11px;background:var(--secondary);display:grid;place-items:center;color:var(--primary);flex:none}
.choice:has(>input:checked) .ci{background:#fff}
.choice .ci svg.i{width:22px;height:22px}
.choice b{display:block;font-size:1rem;font-weight:600;margin-bottom:.15rem}
.choice span.d{color:var(--muted);display:block}
.choice .sub{display:block;margin-top:.6rem;padding-top:.6rem;border-top:1px solid var(--border)}
.choice .sub .opt{display:flex;gap:.5rem;align-items:flex-start;font-weight:400;margin:.25rem 0;font-size:.9rem}
.choice .sub input{margin:.2rem 0 0;accent-color:var(--primary)}
.choice .sub ul{margin:.3rem 0 0;font-size:.9rem}
details.more{margin:.75rem 0 0;font-size:.88rem;color:var(--muted)}
details.more>summary{cursor:pointer;font-weight:500;list-style:none;display:inline-flex;gap:.35rem;align-items:center}
details.more>summary::-webkit-details-marker{display:none}
details.more>summary::before{content:"▸";font-size:.8em}details.more[open]>summary::before{content:"▾"}
details.more>div{margin-top:.5rem;padding:.6rem .8rem;background:hsl(220 20% 98.5%);border:1px solid var(--border);border-radius:var(--radius)}
details.more .grid{margin-top:.5rem}
ol.next{list-style:none;padding:0;margin:0}
ol.next>li{display:flex;gap:.9rem;align-items:center;padding:.85rem 0;border-bottom:1px solid var(--border);margin:0}
ol.next>li:last-child{border-bottom:0;padding-bottom:0}ol.next>li:first-child{padding-top:0}
ol.next .n{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;flex:none;font-weight:700;font-size:13px;
background:var(--primary-soft);color:var(--primary)}
ol.next .n.bad{background:var(--bad);color:#fff}ol.next .n.warn{background:var(--warn-bg);color:var(--warn)}
ol.next .t{flex:1;min-width:0}ol.next .t b{display:block;font-weight:600}ol.next .t span{color:var(--muted);font-size:.9rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin:0 0 1rem}
.tile{background:#fff;border:1px solid var(--border);border-radius:var(--radius-lg);padding:1rem 1.1rem;box-shadow:var(--shadow)}
.tile .k{display:flex;align-items:center;gap:.45rem;color:var(--muted);font-size:.86rem;font-weight:500}
.tile .v{font-size:1.05rem;font-weight:650;margin:.25rem 0 0}.tile .v.ok{color:var(--ok)}.tile .v.warn{color:var(--warn)}
.tabs{display:flex;gap:.25rem;border-bottom:1px solid var(--border);margin:0 0 1rem;overflow-x:auto}
.tabs a{display:inline-flex;gap:.4rem;align-items:center;padding:.55rem .8rem;color:var(--muted);text-decoration:none;font-weight:500;
border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.tabs a.on{color:var(--primary);border-color:var(--primary)}
.person{display:flex;gap:.6rem;align-items:center;min-width:0}
.person b{display:block;font-weight:600}.person small{display:block;color:var(--muted);font-size:12px}
.avatar.lg{width:52px;height:52px;font-size:18px}
.devs{display:flex;flex-wrap:wrap;gap:.3rem}
.dev{display:inline-flex;align-items:center;gap:.3rem;font-size:12px;padding:.1rem .5rem;border:1px solid var(--border);border-radius:99px;
background:#fff;white-space:nowrap}
.dev svg.i{width:14px;height:14px}
.dev.wait{border-color:hsl(40 90% 80%);background:var(--warn-bg);color:var(--warn)}
.dev .on{width:7px;height:7px;border-radius:50%;background:var(--ok)}.dev .off{width:7px;height:7px;border-radius:50%;background:hsl(220 10% 75%)}
.person-head{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;justify-content:space-between;margin:0 0 1.25rem}
.person-head .who2{display:flex;gap:.9rem;align-items:center}
.person-head h1{margin:0 0 .25rem}
.access-row{display:flex;flex-wrap:wrap;gap:.6rem 1rem;align-items:center;justify-content:space-between;padding:.9rem 0;border-bottom:1px solid var(--border)}
.access-row:last-of-type{border-bottom:0}
.access-row .t{flex:1 1 18rem;min-width:0}.access-row .t p{margin:.15rem 0 0;color:var(--muted);font-size:.9rem}
.timeline{list-style:none;padding:0;margin:0;font-size:.9rem}
.timeline li{display:grid;grid-template-columns:8.5rem 1fr;gap:.75rem;padding:.35rem 0;margin:0;border-bottom:1px dashed var(--border)}
.timeline li:last-child{border-bottom:0}.timeline time{color:var(--muted);font-variant-numeric:tabular-nums}
.two{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
.steplist{list-style:none;padding:0;margin:0 0 1rem;counter-reset:s}
.steplist>li{counter-increment:s;display:grid;grid-template-columns:2rem 1fr;gap:.7rem;margin:0 0 .85rem}
.steplist>li::before{content:counter(s);width:26px;height:26px;border-radius:50%;background:var(--primary);color:#fff;display:grid;
place-items:center;font-weight:700;font-size:13px}
input.code{font-family:ui-monospace,Menlo,monospace;letter-spacing:.04em;font-size:1rem}
.result-list{list-style:none;padding:0;margin:0 0 1rem}
.result-list li{display:flex;flex-wrap:wrap;gap:.65rem;align-items:flex-start;padding:.6rem 0;border-bottom:1px solid var(--border);margin:0}
.result-list li:last-child{border-bottom:0}
.result-list .mark{width:24px;height:24px;border-radius:50%;display:grid;place-items:center;flex:none;font-weight:700;font-size:13px;
background:var(--ok-bg);color:var(--ok)}
.result-list .mark.warn{background:var(--warn-bg);color:var(--warn)}
.result-list small{display:block;color:var(--muted)}
.qr-row{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:flex-start;margin:.5rem 0}
figure.qr-letter{margin:.25rem 1.25rem .5rem 0;display:inline-flex;flex-direction:column;align-items:center;gap:.35rem;max-width:180px;vertical-align:top}
figure.qr-letter .qrbox{position:relative}
figure.qr-letter svg{width:150px}
figure.qr-letter .qrbox b{position:absolute;left:-.55rem;top:-.55rem;background:hsl(222 20% 14%);color:#fff;
border-radius:8px;padding:.05rem .5rem;font-size:1.1rem;line-height:1.5}
figure.qr-letter figcaption{font-size:.82rem;color:var(--muted);text-align:center;line-height:1.35}
figure.qr-letter code{word-break:normal;overflow-wrap:anywhere;font-size:.75rem}
.qr-row .screen-only{display:flex;flex-direction:column;align-items:center}
.sheet{background:#fff;color:hsl(222 25% 10%);max-width:840px;margin:0 auto;padding:2rem 2.25rem;border:1px solid var(--border);
border-radius:4px;box-shadow:var(--shadow-pop);font-size:15px;line-height:1.5}
.sheet-head{display:flex;flex-wrap:wrap;justify-content:space-between;gap:1rem;border-bottom:3px solid hsl(222 25% 10%);
padding-bottom:.8rem;margin-bottom:1rem}
.sheet-head h2{font-size:1.45rem;margin:0}.sheet-head p{margin:.15rem 0 0}
.stamp{border:2px solid var(--bad);color:var(--bad);border-radius:6px;padding:.35rem .7rem;font-weight:800;letter-spacing:.06em;
text-transform:uppercase;font-size:.85rem;text-align:center;align-self:flex-start;line-height:1.3}
.sheet .once{display:flex;gap:.6rem;align-items:flex-start;border:2px solid var(--bad);background:var(--bad-bg);border-radius:8px;
padding:.7rem .9rem;margin:0 0 1rem;font-weight:500}
.hstep{display:grid;grid-template-columns:2.6rem 1fr;gap:1rem;padding:1.1rem 0;border-bottom:1px dashed hsl(220 10% 70%);break-inside:avoid}
.hstep:last-of-type{border-bottom:0}
.hstep .num{width:2.3rem;height:2.3rem;border-radius:50%;background:hsl(222 25% 10%);color:#fff;display:grid;place-items:center;
font-weight:800;font-size:1.15rem}
.hstep h3{margin:0 0 .35rem;font-size:1.1rem}
.hstep ol{margin:.25rem 0 .5rem}
.hstep .val{font-family:ui-monospace,Menlo,monospace;font-size:1.05rem;background:var(--warn-bg);border:1px dashed hsl(40 80% 60%);
padding:.25rem .55rem;border-radius:6px;display:inline-block;margin:.1rem 0}
.until{display:inline-flex;gap:.3rem;align-items:center;font-weight:600;color:var(--warn)}
.screen-tag{display:inline-block;margin-top:.3rem;font-size:11px;font-weight:700;color:var(--bad);text-transform:uppercase;letter-spacing:.05em}
.sheet-foot{margin-top:1rem;padding-top:.8rem;border-top:3px solid hsl(222 25% 10%);display:flex;flex-wrap:wrap;gap:.5rem 2rem;font-size:.92rem}
.print-only,.print-only-inline{display:none}
@media (max-width:900px){.two{grid-template-columns:1fr}}
@media (max-width:640px){
.choices.c2{grid-template-columns:1fr}
ol.next>li{flex-wrap:wrap}ol.next .btn{width:100%}
.tiles{grid-template-columns:1fr 1fr;gap:.6rem}.tile{padding:.7rem .8rem}
table.stack .badge{white-space:normal}
table.stack td.cell-person{grid-template-columns:1fr}table.stack td.cell-person::before{display:none}
.sheet{padding:1.1rem}.hstep{grid-template-columns:1fr;gap:.4rem}figure.qr-letter svg{width:120px}
}
@media print{
body{background:#fff}
.sidebar,.mobilebar,.banner,.noprint,.page-head,.flash,.idle-toast,.scrim,#nav-toggle{display:none!important}
.shell,.content,main{display:block;padding:0;margin:0;max-width:none}
.sheet{border:0;box-shadow:none;padding:0;max-width:none;font-size:12pt}
.sheet .screen-only{display:none!important}.sheet .print-only{display:block}.sheet .print-only-inline{display:inline}
.hstep{break-inside:avoid;padding:.7rem 0}.sheet .once{margin-bottom:.4rem}figure.qr-letter svg{width:115px}
}
"""

JS = r"""
(function () {
  "use strict";
  var doc = document;
  var body = doc.body;
  var ACTIVITY = "legatto-console-activity";

  function store(fn) { try { return fn(window.localStorage); } catch (e) { return null; } }

  // Busy state: a submitted form shows a spinner and cannot be sent twice.
  doc.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.getAttribute("data-busy") === "1") { ev.preventDefault(); return; }
    form.setAttribute("data-busy", "1");
    var button = ev.submitter || form.querySelector("button[type=submit]");
    Array.prototype.forEach.call(form.querySelectorAll("button"), function (b) { b.disabled = true; });
    if (button) {
      var label = button.getAttribute("data-busy-label") || "Trwa…";
      button.setAttribute("aria-busy", "true");
      button.textContent = "";
      var spin = doc.createElement("span");
      spin.className = "spinner";
      spin.setAttribute("aria-hidden", "true");
      button.appendChild(spin);
      button.appendChild(doc.createTextNode(" " + label));
    }
    var note = form.querySelector(".busy-note");
    if (note) note.hidden = false;
    store(function (s) { s.setItem(ACTIVITY, String(Date.now())); });
  });
  // Back button restores a page from the cache with disabled buttons: reload it instead.
  window.addEventListener("pageshow", function (ev) { if (ev.persisted) window.location.reload(); });

  // Reveal and copy secrets.
  function flashLabel(el, text) {
    var old = el.getAttribute("data-label") || el.textContent;
    el.setAttribute("data-label", old);
    el.textContent = text;
    window.setTimeout(function () { el.textContent = old; }, 2500);
  }
  doc.addEventListener("click", function (ev) {
    var el = ev.target instanceof Element ? ev.target.closest("[data-reveal],[data-copy]") : null;
    if (!el) return;
    var box = doc.getElementById(el.getAttribute("data-reveal") || el.getAttribute("data-copy"));
    if (!box) return;
    ev.preventDefault();
    if (el.hasAttribute("data-reveal")) {
      var hidden = box.classList.toggle("blurred");
      el.textContent = hidden ? "Pokaż" : "Ukryj";
      el.setAttribute("aria-pressed", hidden ? "false" : "true");
      box.setAttribute("aria-hidden", hidden ? "true" : "false");
      return;
    }
    var text = box.getAttribute("data-value") || box.textContent.trim();
    if (!navigator.clipboard) { flashLabel(el, "Skopiuj ręcznie"); return; }
    navigator.clipboard.writeText(text).then(function () { flashLabel(el, "Skopiowano"); },
                                             function () { flashLabel(el, "Skopiuj ręcznie"); });
  });
  Array.prototype.forEach.call(doc.querySelectorAll("[data-js-only]"), function (el) { el.hidden = false; });
  // Print the handover card (the page's print stylesheet keeps only the card).
  Array.prototype.forEach.call(doc.querySelectorAll("[data-print]"), function (el) {
    el.addEventListener("click", function () { window.print(); });
  });

  // Automatic download, once per file and browser tab.
  var auto = doc.querySelector("a[data-autodownload]");
  if (auto) {
    var key = "legatto-console-dl:" + auto.getAttribute("data-autodownload");
    var done = false;
    try { done = window.sessionStorage.getItem(key) === "1"; window.sessionStorage.setItem(key, "1"); } catch (e) { done = false; }
    if (!done) window.setTimeout(function () { auto.click(); }, 400);
  }

  // Bank-style idle logout: no activity for data-idle seconds in any tab -> logout and back to the login page.
  if (body.hasAttribute("data-clear-activity")) store(function (s) { s.removeItem(ACTIVITY); });
  var idle = parseInt(body.getAttribute("data-idle") || "0", 10);
  if (idle > 0) {
    var limit = idle * 1000;
    var pingUrl = body.getAttribute("data-ping");
    var lastPing = Date.now();
    var toast = doc.getElementById("idle-toast");
    var toastText = doc.getElementById("idle-toast-text");
    var sent = false;
    var now = function () { return Date.now(); };
    var last = function () {
      var v = parseInt(store(function (s) { return s.getItem(ACTIVITY); }) || "0", 10);
      return v > 0 ? v : now();
    };
    if (!store(function (s) { return s.getItem(ACTIVITY); })) store(function (s) { s.setItem(ACTIVITY, String(now())); });
    var lastTouch = 0;
    var touch = function () {
      var t = now();
      if (t - lastTouch < 2000) return;
      lastTouch = t;
      store(function (s) { s.setItem(ACTIVITY, String(t)); });
      if (toast) toast.hidden = true;
      if (pingUrl && t - lastPing > 30000) {
        lastPing = t;
        fetch(pingUrl, { credentials: "same-origin", cache: "no-store" }).then(function (r) {
          if (r.status === 401) window.location.reload();
        }, function () {});
      }
    };
    ["pointerdown", "keydown", "scroll", "touchstart", "mousemove", "wheel"].forEach(function (name) {
      window.addEventListener(name, touch, { passive: true });
    });
    var logout = function () {
      if (sent) return;
      sent = true;
      store(function (s) { s.removeItem(ACTIVITY); });
      var form = doc.getElementById("idle-logout");
      if (form) form.submit(); else window.location.reload();
    };
    window.setInterval(function () {
      var quiet = now() - last();
      if (quiet >= limit) { logout(); return; }
      if (toast && quiet >= limit - 60000) {
        toastText.textContent = "Brak aktywności — automatyczne wylogowanie za " + Math.ceil((limit - quiet) / 1000) + " s.";
        toast.hidden = false;
      }
    }, 1000);
    var stay = doc.getElementById("idle-stay");
    if (stay) stay.addEventListener("click", function () { lastTouch = 0; lastPing = 0; touch(); });
  }
})();
"""

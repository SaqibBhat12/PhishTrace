(()=>{
  'use strict';
  const copyButton=document.getElementById('copy-case-url');
  const region=document.getElementById('toast-region');
  if(!copyButton)return;
  let timer;
  function notify(message,kind='info'){
    if(!region)return;
    region.replaceChildren();
    const toast=document.createElement('div');toast.className=`toast toast-${kind}`;toast.textContent=message;region.appendChild(toast);
    clearTimeout(timer);timer=setTimeout(()=>toast.remove(),3200);
  }
  copyButton.addEventListener('click',async()=>{
    try{await navigator.clipboard.writeText(copyButton.dataset.copyText||'');notify('Normalized URL copied to clipboard.','success');}
    catch(_){notify('Clipboard access is unavailable. Select the URL shown in the case header to copy it manually.','error');}
  });
})();

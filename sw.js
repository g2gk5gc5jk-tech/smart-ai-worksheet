// No storage of payroll or session responses.
self.addEventListener('fetch',e=>{
 if(e.request.mode==='navigate')e.respondWith(fetch(e.request).catch(()=>new Response('<meta charset=utf-8><p>İnternet bağlantısını yoxlayın.</p><a href="./worksheet-v9.0.html">Yenilə</a>',{headers:{'Content-Type':'text/html; charset=utf-8'}})))
})

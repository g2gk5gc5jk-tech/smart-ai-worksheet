const cache='terra-91-shell-13', page='worksheet-v9.1.html'
const files=[page,'exports912.js','terra91.webmanifest','terra91-192.png','terra91-512.png'].map(f=>new URL(f,self.location.href).href)
self.addEventListener('install',e=>e.waitUntil((async()=>{
 const c=await caches.open(cache)
 await c.addAll(files.map(url=>new Request(url,{cache:'reload'})))
 await self.skipWaiting()
})()))
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()))
self.addEventListener('fetch',e=>{
 const url=new URL(e.request.url)
 if(e.request.method!=='GET'||!files.includes(url.origin+url.pathname))return
 const clean=url.origin+url.pathname
 e.respondWith((async()=>{
 const c=await caches.open(cache)
 return await c.match(clean)||fetch(e.request)
 })())
})

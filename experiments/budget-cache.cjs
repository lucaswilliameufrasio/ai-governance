// Deterministic concurrent interleaving: read all, then commit all.
for(const burst of [1,10,100,1000,10000]){
 let balance=10000
 const requests=Array.from({length:burst},()=>250)
 const accepted=requests.filter(cost=>balance>=cost)
 for(const cost of accepted){balance-=cost}
 let reserved=10000
 for(const cost of requests){if(reserved>=cost){reserved-=cost}}
 console.log('budget',burst,'naive',10000-balance,'atomic',10000-reserved)
}
for(const ttl of [1,5,60,300]){
 let stale=0
 for(let ms=0;ms<300000;ms+=10){
 if(ms>=100&&ms<ttl*1000){stale++}
 }
 console.log('ttl',ttl,'stale',stale)
}

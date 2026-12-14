(()=>{
  'use strict';
  const host=document.getElementById('evidence-graph');
  const status=document.getElementById('graph-status');
  if(!host)return;
  const fail=message=>{host.textContent=message;if(status)status.textContent=message;};
  let data,evidence=[];
  try{
    const source=document.getElementById('graph-data');
    if(!source)throw new Error('Graph data is missing.');
    data=JSON.parse(source.textContent||'{}');
    if(!data||!Array.isArray(data.nodes)||!Array.isArray(data.edges))throw new Error('Graph data has an invalid structure.');
    const evSource=document.getElementById('evidence-data');
    evidence=evSource?JSON.parse(evSource.textContent||'[]'):[];
    if(!Array.isArray(evidence))evidence=[];
  }catch(error){fail('Evidence graph unavailable: '+error.message);return;}
  const nodes=data.nodes.filter(n=>n&&typeof n.id==='string'&&typeof n.label==='string'&&Array.isArray(n.evidence_ids)&&n.evidence_ids.length);
  if(!nodes.length){fail('No evidence-backed graph nodes were collected.');return;}
  const ids=new Set(nodes.map(n=>n.id));
  const edges=data.edges.filter(e=>e&&ids.has(e.source)&&ids.has(e.target)&&Array.isArray(e.evidence_ids)&&e.evidence_ids.length);
  const NS='http://www.w3.org/2000/svg';
  const width=1380,columnGap=190,top=42,rowGap=74,margin=70;
  const columns=Array.from({length:7},()=>[]);
  const columnOf=node=>{
    const roles=node.roles||[];
    if(roles.includes('initial')||roles.includes('submitted'))return 0;
    if(node.kind==='domain')return 1;
    if(node.kind==='ip'||node.kind==='certificate')return 2;
    if(node.kind==='page')return 3;
    if(node.kind==='form')return 4;
    if(roles.includes('final'))return 5;
    return 6;
  };
  nodes.forEach(node=>columns[columnOf(node)].push(node));
  const height=Math.max(440,...columns.map(col=>top+col.length*rowGap+margin));
  const svg=document.createElementNS(NS,'svg');
  svg.setAttribute('viewBox',`0 0 ${width} ${height}`);svg.setAttribute('preserveAspectRatio','xMinYMin meet');svg.setAttribute('role','group');
  svg.setAttribute('aria-label','Evidence graph. Each node links to supporting records; highlighted edges mark key investigation paths.');
  const defs=document.createElementNS(NS,'defs');
  const marker=document.createElementNS(NS,'marker');marker.setAttribute('id','arrow');marker.setAttribute('viewBox','0 0 10 10');marker.setAttribute('refX','8');marker.setAttribute('refY','5');marker.setAttribute('markerWidth','6');marker.setAttribute('markerHeight','6');marker.setAttribute('orient','auto');
  const arrow=document.createElementNS(NS,'path');arrow.setAttribute('d','M 0 0 L 10 5 L 0 10 z');arrow.setAttribute('fill','#577080');marker.appendChild(arrow);defs.appendChild(marker);svg.appendChild(defs);
  const world=document.createElementNS(NS,'g');svg.appendChild(world);host.replaceChildren(svg);
  const palette={url:'#147d92',domain:'#167d68',ip:'#7159a6',page:'#2c6fbb',form:'#b67617',certificate:'#7652a5',resource:'#607184',external:'#b44750',script:'#607184',unknown:'#67788a',item:'#596579'};
  const positions=new Map();
  columns.forEach((column,colIndex)=>column.forEach((node,rowIndex)=>positions.set(node.id,{x:margin+colIndex*columnGap,y:top+rowIndex*rowGap})));
  const edgeEls=[];
  for(const edge of edges){
    const group=document.createElementNS(NS,'g');group.setAttribute('class',edge.priority?'edge-group priority':'edge-group');
    const line=document.createElementNS(NS,'line');line.setAttribute('stroke','#526d7b');line.setAttribute('stroke-width','1.5');line.setAttribute('marker-end','url(#arrow)');if(edge.priority)line.classList.add('edge-priority');
    const title=document.createElementNS(NS,'title');title.textContent=`${edge.relation_type||edge.relation}; evidence ${edge.evidence_ids.join(', ')}`;line.appendChild(title);
    const label=document.createElementNS(NS,'text');label.setAttribute('class','edge-label');label.setAttribute('text-anchor','middle');label.textContent=edge.relation_type||edge.relation||'related';
    group.dataset.priority=edge.priority?'true':'false';group.dataset.source=edge.source;group.dataset.target=edge.target;
    group.append(line,label);world.appendChild(group);edgeEls.push({edge,line,label,group});
  }
  const nodeEls=new Map();
  for(const node of nodes){
    const group=document.createElementNS(NS,'g');group.setAttribute('class','node-group');
    if((node.roles||[]).includes('initial'))group.classList.add('initial');if((node.roles||[]).includes('final'))group.classList.add('final');
    group.setAttribute('tabindex','0');group.setAttribute('role','button');group.setAttribute('aria-label',`${node.kind||'item'}: ${node.label}. Select to show evidence.`);
    const shape=document.createElementNS(NS,'circle');shape.setAttribute('class','node-shape');shape.setAttribute('r',node.kind==='url'?13:10);shape.setAttribute('fill',palette[node.kind]||palette.item);
    const title=document.createElementNS(NS,'title');title.textContent=`${node.label}; ${node.evidence_ids.length} supporting evidence records`;shape.appendChild(title);
    const text=document.createElementNS(NS,'text');text.setAttribute('text-anchor','middle');text.setAttribute('y','27');text.textContent=node.label.length>32?node.label.slice(0,29)+'…':node.label;
    group.append(shape,text);world.appendChild(group);nodeEls.set(node.id,group);
    const select=()=>showEvidence(node,group);
    group.addEventListener('click',select);group.addEventListener('keydown',event=>{
      if(event.key==='Enter'||event.key===' '){event.preventDefault();select();return;}
      const delta=event.shiftKey?20:10,offset={ArrowLeft:[-delta,0],ArrowRight:[delta,0],ArrowUp:[0,-delta],ArrowDown:[0,delta]}[event.key];
      if(!offset)return;event.preventDefault();const point=positions.get(node.id);positions.set(node.id,{x:point.x+offset[0],y:point.y+offset[1]});draw();
      if(status)status.textContent=`Moved ${node.label} with the keyboard.`;
    });
    let dragging=false;
    group.addEventListener('pointerdown',event=>{dragging=true;try{group.setPointerCapture(event.pointerId);}catch(_){}event.preventDefault();});
    group.addEventListener('pointermove',event=>{if(!dragging)return;const matrix=world.getScreenCTM();if(!matrix)return;const point=svg.createSVGPoint();point.x=event.clientX;point.y=event.clientY;const converted=point.matrixTransform(matrix.inverse());positions.set(node.id,{x:converted.x,y:converted.y});draw();});
    const stopDrag=()=>{dragging=false;};group.addEventListener('pointerup',stopDrag);group.addEventListener('pointercancel',stopDrag);group.addEventListener('lostpointercapture',stopDrag);
  }
  function showEvidence(node,group){
    document.querySelectorAll('.node-group.selected').forEach(el=>el.classList.remove('selected'));group.classList.add('selected');
    const related=new Set([node.id]);
    for(const {edge,group:edgeGroup} of edgeEls){const connected=edge.source===node.id||edge.target===node.id;edgeGroup.classList.toggle('connected',connected);edgeGroup.classList.toggle('dimmed',!connected);if(connected){related.add(edge.source);related.add(edge.target);}}
    for(const [id,nodeGroup] of nodeEls){nodeGroup.classList.toggle('dimmed',!related.has(id));}
    const panel=document.getElementById('graph-evidence-detail');if(!panel)return;
    panel.replaceChildren();const heading=document.createElement('strong');heading.textContent=node.label;panel.appendChild(heading);
    const summary=document.createElement('p');summary.textContent=`${node.roles?.join(', ')||node.kind||'entity'} · ${node.evidence_ids.length} supporting record(s)`;panel.appendChild(summary);
    const list=document.createElement('ul');
    for(const id of node.evidence_ids){const item=evidence.find(record=>record.id===id);const li=document.createElement('li');const link=document.createElement('a');link.href=`#${encodeURIComponent(id)}`;link.textContent=id;li.appendChild(link);li.append(document.createTextNode(` · ${item?.evidence_type||'evidence'} · ${item?.severity||'unknown'} · ${item?.finding||'Finding unavailable'}`));list.appendChild(li);}
    panel.appendChild(list);if(status)status.textContent=`Selected ${node.label}; ${node.evidence_ids.length} supporting evidence records.`;
  }
  function draw(){
    for(const {edge,line,label} of edgeEls){const source=positions.get(edge.source),target=positions.get(edge.target);if(!source||!target)continue;line.setAttribute('x1',source.x);line.setAttribute('y1',source.y);line.setAttribute('x2',target.x);line.setAttribute('y2',target.y);label.setAttribute('x',(source.x+target.x)/2);label.setAttribute('y',(source.y+target.y)/2-5);}
    for(const [id,group] of nodeEls){const point=positions.get(id);group.setAttribute('transform',`translate(${point.x},${point.y})`);}
  }
  const typeFilter=document.getElementById('graph-type-filter');
  const priorityFilter=document.getElementById('graph-priority-filter');
  if(typeFilter){const kinds=[...new Set(nodes.map(node=>node.kind||'item'))].sort();for(const kind of kinds){const option=document.createElement('option');option.value=kind;option.textContent=kind.charAt(0).toUpperCase()+kind.slice(1);typeFilter.appendChild(option);}}
  function applyFilters(){
    const kind=typeFilter?.value||'',priorityOnly=Boolean(priorityFilter?.checked);
    for(const [id,group] of nodeEls){const node=nodes.find(item=>item.id===id);group.classList.toggle('filtered-out',Boolean(kind&&node?.kind!==kind));group.classList.remove('dimmed');}
    for(const {edge,group} of edgeEls){const sourceHidden=nodeEls.get(edge.source)?.classList.contains('filtered-out'),targetHidden=nodeEls.get(edge.target)?.classList.contains('filtered-out');group.classList.toggle('filtered-out',Boolean((priorityOnly&&!edge.priority)||sourceHidden||targetHidden));group.classList.remove('dimmed','connected');}
    document.querySelectorAll('.node-group.selected').forEach(el=>el.classList.remove('selected'));
    const panel=document.getElementById('graph-evidence-detail');if(panel){panel.replaceChildren();const heading=document.createElement('strong');heading.textContent='Node evidence';panel.appendChild(heading);const message=document.createElement('p');message.textContent='Select a graph node to inspect its supporting evidence.';panel.appendChild(message);}
    if(status)status.textContent=`Graph filters applied: ${kind||'all node types'}${priorityOnly?', priority connections only':''}.`;
  }
  typeFilter?.addEventListener('change',applyFilters);priorityFilter?.addEventListener('change',applyFilters);
  draw();let scale=1;
  const setScale=value=>{scale=Math.max(.45,Math.min(2.3,value));world.setAttribute('transform',`translate(${width/2*(1-scale)},${height/2*(1-scale)}) scale(${scale})`);if(status)status.textContent=`Graph zoom ${Math.round(scale*100)} percent.`;};
  document.querySelectorAll('[data-zoom]').forEach(button=>button.addEventListener('click',()=>{const action=button.dataset.zoom;if(action==='in')setScale(scale*1.18);else if(action==='out')setScale(scale/1.18);else setScale(1);}));
  svg.addEventListener('wheel',event=>{event.preventDefault();setScale(scale*(event.deltaY<0?1.08:.92));},{passive:false});
  if(status)status.textContent=`Evidence graph: ${nodes.length} evidence-backed nodes and ${edges.length} evidence-backed relationships. Initial node is gold; final destination is green.`;
})();

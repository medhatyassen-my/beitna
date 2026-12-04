/* Beitna household tasks UI.
 * Data access is household-scoped by the current RLS policies.
 */
function taskDateLabel(value){
 if(!value)return 'بدون موعد';
 const d=new Date(value);
 if(Number.isNaN(d.getTime()))return 'بدون موعد';
 return new Intl.DateTimeFormat('ar-SA',{weekday:'short',day:'numeric',month:'short'}).format(d);
}
function taskDateTimeLocal(value){
 if(!value)return '';
 const d=new Date(value);
 if(Number.isNaN(d.getTime()))return '';
 const local=new Date(d.getTime()-d.getTimezoneOffset()*60000);
 return local.toISOString().slice(0,16);
}
function taskAggregateStatus(task,rows){
 if(!rows.length)return 'new';
 // Regular members only receive their own assignment through RLS.
 // Show personal progress for them; managers see the combined task status.
 if(!canManageTasks()){
  const own=rows.find(x=>x.user_id===user?.id);
  return own?.status||'new';
 }
 if(rows.every(x=>x.status==='completed'))return 'completed';
 if(rows.some(x=>x.status==='in_progress'||x.status==='completed'))return 'in_progress';
 return 'new';
}
function taskStatusLabel(status){
 return status==='completed'?'مكتملة':status==='in_progress'?'قيد التنفيذ':'جديدة';
}
function taskStatusChip(status){
 return '<span class="task-chip '+(status==='completed'?'status-completed':status==='in_progress'?'status-progress':'status-new')+'">'+taskStatusLabel(status)+'</span>';
}
function taskPriorityLabel(priority){
 return priority==='urgent'?'عاجلة':priority==='high'?'مهمة':priority==='low'?'منخفضة':'عادية';
}
function taskPriorityChip(priority){
 return '<span class="task-chip priority-'+esc(priority)+'">'+taskPriorityLabel(priority)+'</span>';
}
function taskRowsFor(task){
 return (taskAssignments||[]).filter(x=>x.task_id===task.id);
}
function taskIsOverdue(task,rows){
 return !!task.due_at && new Date(task.due_at).getTime()<Date.now() && taskAggregateStatus(task,rows)!=='completed';
}
function taskVisibleByFilter(task,rows){
 if(taskFilter==='mine')return rows.some(x=>x.user_id===user.id);
 if(taskFilter==='shared')return task.task_type==='shared';
 if(taskFilter==='overdue')return taskIsOverdue(task,rows);
 if(taskFilter==='completed')return taskAggregateStatus(task,rows)==='completed';
 return true;
}
function taskCardHtml(task,manager){
 const rows=taskRowsFor(task);
 const status=taskAggregateStatus(task,rows);
 const overdue=taskIsOverdue(task,rows);
 const query=String($('tasksSearch')?.value||'').trim().toLocaleLowerCase();
 const priorityFilter=$('tasksPriorityFilter')?.value||'all';
 const names=rows.map(x=>String(x.assignee_display_name||'').toLocaleLowerCase()).join(' ');
 if(query && !(String(task.title||'').toLocaleLowerCase().includes(query) ||
              String(task.description||'').toLocaleLowerCase().includes(query) || names.includes(query)))return '';
 if(priorityFilter!=='all' && task.priority!==priorityFilter)return '';
 let html='<article class="task-card">';
 html+='<div class="task-card-head"><div style="min-width:0;flex:1"><div class="task-card-title">'+esc(task.title)+'</div>';
 if(task.description)html+='<div class="task-card-description">'+esc(task.description)+'</div>';
 html+='</div><div class="task-card-actions">';
 if(manager){
  html+='<button type="button" class="secondary small" onclick="openTaskModal(\''+task.id+'\')">تعديل</button>';
  html+='<button type="button" class="danger small" onclick="deleteHouseholdTask(\''+task.id+'\')">حذف</button>';
 }
 html+='</div></div>';
 html+='<div class="task-card-meta">';
 html+='<span class="task-chip">'+(task.task_type==='shared'?'👥 مهمة مشتركة':'👤 مهمة مسندة')+'</span>';
 html+=taskPriorityChip(task.priority);
 html+=taskStatusChip(status);
 html+='<span class="task-chip">📅 '+esc(taskDateLabel(task.due_at))+'</span>';
 if(overdue)html+='<span class="task-chip status-overdue">متأخرة</span>';
 html+='</div>';
 if(rows.length){
  html+='<div class="task-assignees">';
  rows.forEach(row=>{
   html+='<div class="task-assignee"><span class="task-assignee-name">'+esc(row.assignee_display_name||'عضو البيت')+(row.user_id===user.id?' (أنت)':'')+'</span>';
   html+='<div class="task-assignee-controls"><select aria-label="حالة المهمة" onchange="updateTaskAssignment(\''+row.id+'\',this.value)">';
   [['new','جديدة'],['in_progress','قيد التنفيذ'],['completed','مكتملة']].forEach(opt=>{
    html+='<option value="'+opt[0]+'" '+(row.status===opt[0]?'selected':'')+'>'+opt[1]+'</option>';
   });
   html+='</select></div></div>';
  });
  html+='</div>';
 }
 if(!rows.length)html+='<div class="tasks-empty">لا يوجد مكلفون بهذه المهمة.</div>';
 html+='</article>';
 return html;
}
function renderTaskStats(visibleTasks){
 const rows=visibleTasks.map(t=>({task:t,rows:taskRowsFor(t)}));
 const today=dateKey(new Date());
 const total=rows.length;
 const todayCount=rows.filter(x=>x.task.due_at && dateKey(new Date(x.task.due_at))===today && taskAggregateStatus(x.task,x.rows)!=='completed').length;
 const progress=rows.reduce((n,x)=>n+x.rows.filter(a=>a.status==='in_progress').length,0);
 const overdue=rows.filter(x=>taskIsOverdue(x.task,x.rows)).length;
 const completed=rows.filter(x=>taskAggregateStatus(x.task,x.rows)==='completed').length;
 const set=(id,value)=>{const el=$(id);if(el)el.textContent=String(value)};
 set('tasksTotalCount',total);set('tasksTodayCount',todayCount);set('tasksProgressCount',progress);set('tasksOverdueCount',overdue);set('tasksCompletedCount',completed);
 set('homeTasksTotal',total);set('homeTasksProgress',progress);set('homeTasksCompleted',completed);set('homeTasksOverdue',overdue);
 set('dailyTasksValue',todayCount+' مهام');
 set('dailyTasksNote',overdue?overdue+' متأخرة · '+completed+' مكتملة':'مهام المنزل المسجلة لهذا اليوم');
}
function setTaskFilter(value,button){
 taskFilter=value;
 document.querySelectorAll('[data-task-filter]').forEach(el=>el.classList.toggle('active',el.dataset.taskFilter===value));
 renderHouseholdTasks();
}
function setTaskView(value,button){
 taskViewMode=value;
 document.querySelectorAll('[data-task-view]').forEach(el=>el.classList.toggle('active',el.dataset.taskView===value));
 renderHouseholdTasks();
}
async function loadHouseholdTasks(){
 if(!household?.id)return;
 const manager=canManageTasks();
 const host=$('tasksContent');
 if(host && !householdTasks.length)host.innerHTML='<div class="empty">جاري تحميل المهام...</div>';
 taskLoadError='';
 const tasksQuery=sb.from('household_tasks').select('*').eq('household_id',household.id).order('created_at',{ascending:false});
 const assignmentsQuery=sb.from('task_assignments').select('*').eq('household_id',household.id).order('assigned_at',{ascending:true});
 const membersQuery=manager?sb.rpc('list_household_task_members',{p_household_id:household.id}):Promise.resolve({data:[],error:null});
 const [tasksResult,assignmentsResult,membersResult]=await Promise.all([tasksQuery,assignmentsQuery,membersQuery]);
 if(tasksResult.error||assignmentsResult.error||membersResult.error){
  taskLoadError=tasksResult.error?.message||assignmentsResult.error?.message||membersResult.error?.message||'تعذر تحميل المهام';
  if(host)host.innerHTML='<div class="tasks-empty">تعذر تحميل المهام: '+esc(taskLoadError)+'<div style="margin-top:12px"><button class="secondary small" type="button" onclick="loadHouseholdTasks()">إعادة المحاولة</button></div></div>';
  console.error('Household task load failed:',taskLoadError);
  return;
 }
 householdTasks=tasksResult.data||[];
 taskAssignments=assignmentsResult.data||[];
 taskMembers=membersResult.data||[];
 renderHouseholdTasks();
}
function renderHouseholdTasks(){
 const host=$('tasksContent');
 if(!host)return;
 const manager=canManageTasks();
 const title=$('tasksPageTitle');
 const subtitle=$('tasksPageSubtitle');
 const create=$('createTaskButton');
 if(title)title.textContent=manager?'إدارة مهام المنزل':'مهامي';
 if(subtitle)subtitle.textContent=manager?'إنشاء المهام وتوزيعها ومتابعة تنفيذها داخل '+(household?.name||'المنزل'):'المهام المسندة إليك في '+(household?.name||'المنزل');
 if(create)create.style.display=manager?'':'none';
 const visible=(householdTasks||[]).filter(task=>taskVisibleByFilter(task,taskRowsFor(task)));
 renderTaskStats(visible);
 if(!visible.length){
  host.innerHTML='<div class="tasks-empty">'+(taskFilter==='all'?'لا توجد مهام في هذا المنزل بعد.': 'لا توجد مهام تطابق هذا الاختيار.')+(manager?'<div style="margin-top:10px"><button type="button" onclick="openTaskModal()">＋ إنشاء أول مهمة</button></div>':'')+'</div>';
  return;
 }
 if(taskViewMode==='board'){
  const columns=[['new','جديدة','status-new'],['in_progress','قيد التنفيذ','status-progress'],['completed','مكتملة','status-completed']];
  host.innerHTML='<div class="tasks-board">'+columns.map(col=>{
   const list=visible.filter(t=>taskAggregateStatus(t,taskRowsFor(t))===col[0]);
   return '<section class="tasks-board-column"><div class="tasks-board-title"><span>'+col[1]+'</span><span class="task-chip '+col[2]+'">'+list.length+'</span></div>'+
    (list.map(t=>taskCardHtml(t,manager)).join('')||'<div class="subtle" style="padding:14px;text-align:center">لا توجد مهام</div>')+'</section>';
  }).join('')+'</div>';
 }else{
  const cards=visible.map(t=>taskCardHtml(t,manager)).filter(Boolean);
  host.innerHTML=cards.length?'<div class="tasks-list">'+cards.join('')+'</div>':'<div class="tasks-empty">لا توجد مهام تطابق البحث.</div>';
 }
}
function openTaskModal(taskId){
 if(!canManageTasks())return msg('إضافة المهام متاحة لمسؤول المهام أو مدير المنزل');
 const existing=taskId?householdTasks.find(t=>t.id===taskId):null;
 if(taskId&&!existing)return msg('المهمة غير موجودة');
 const currentAssignments=existing?taskRowsFor(existing):[];
 const currentIds=currentAssignments.map(x=>x.user_id);
 const type=existing?.task_type||'assigned';
 const due=taskDateTimeLocal(existing?.due_at);
 if(!taskMembers?.length)return msg('لا يوجد أعضاء نشطون متاحون لتكليفهم بمهام هذا المنزل');
 const memberHtml=taskMembers.map(m=>{
  const name=m.display_name||m.email||'عضو';
  const roles=(m.roles||[]).join(' · ');
  return '<label class="tasks-assignee-option"><input type="checkbox" name="taskAssignees" value="'+m.user_id+'" '+(currentIds.includes(m.user_id)?'checked':'')+' onchange="syncTaskTypeSelection()"><span><b>'+esc(name)+'</b><small class="subtle" style="display:block">'+esc(m.email||roles)+'</small></span></label>';
 }).join('');
 modal('<h3>'+(existing?'تعديل المهمة':'إضافة مهمة')+'</h3>'+
  '<div class="tasks-modal-form">'+
  '<div class="field"><label>عنوان المهمة *</label><input id="taskTitle" maxlength="160" value="'+esc(existing?.title||'')+'" placeholder="مثال: تنظيف المطبخ"></div>'+
  '<div class="field"><label>الوصف</label><textarea id="taskDescription" rows="3" placeholder="تفاصيل المهمة...">'+esc(existing?.description||'')+'</textarea></div>'+
  '<div class="grid2"><div class="field"><label>نوع المهمة</label><select id="taskType" onchange="syncTaskTypeSelection()"><option value="assigned" '+(type==='assigned'?'selected':'')+'>مسندة لشخص واحد</option><option value="shared" '+(type==='shared'?'selected':'')+'>مشتركة لأكثر من شخص</option></select></div>'+
  '<div class="field"><label>الأولوية</label><select id="taskPriority">'+[['low','منخفضة'],['normal','عادية'],['high','مهمة'],['urgent','عاجلة']].map(x=>'<option value="'+x[0]+'" '+((existing?.priority||'normal')===x[0]?'selected':'')+'>'+x[1]+'</option>').join('')+'</select></div></div>'+
  '<div class="field"><label>تاريخ الاستحقاق</label><input id="taskDue" type="datetime-local" value="'+due+'"></div>'+
  '<div class="field"><label>المسؤولون عن المهمة *</label><div class="tasks-assignee-picker">'+memberHtml+'</div><small class="subtle" id="taskAssigneeHint">اختر شخصًا واحدًا للمهمة المسندة.</small></div>'+
  '<div class="row"><button type="button" onclick="submitHouseholdTask('+(existing?'\''+existing.id+'\'':'null')+')">'+(existing?'حفظ التعديلات':'إنشاء المهمة')+'</button><button class="secondary" type="button" onclick="closeModal()">إلغاء</button></div>'+
  '</div>');
 syncTaskTypeSelection();
}
function syncTaskTypeSelection(){
 const type=$('taskType')?.value||'assigned';
 const boxes=[...document.querySelectorAll('input[name="taskAssignees"]')];
 if(type==='assigned'){
  const checked=boxes.filter(x=>x.checked);
  checked.slice(1).forEach(x=>x.checked=false);
 }
 const n=boxes.filter(x=>x.checked).length;
 const hint=$('taskAssigneeHint');
 if(hint)hint.textContent=type==='assigned'?'اختر شخصًا واحدًا فقط.':'اختر شخصين على الأقل للمهمة المشتركة.';
}
async function submitHouseholdTask(taskId){
 if(!canManageTasks())return msg('لا تملك صلاحية إدارة المهام');
 const title=$('taskTitle')?.value.trim()||'';
 const description=$('taskDescription')?.value.trim()||'';
 const type=$('taskType')?.value||'assigned';
 const priority=$('taskPriority')?.value||'normal';
 const dueValue=$('taskDue')?.value||'';
 const assignees=[...document.querySelectorAll('input[name="taskAssignees"]:checked')].map(x=>x.value);
 if(!title)return msg('اكتب عنوان المهمة');
 if(!assignees.length)return msg('اختر شخصًا واحدًا على الأقل');
 if(type==='assigned'&&assignees.length!==1)return msg('المهمة المسندة تتطلب مسؤولًا واحدًا');
 if(type==='shared'&&assignees.length<2)return msg('المهمة المشتركة تتطلب شخصين على الأقل');
 const dueAt=dueValue?new Date(dueValue).toISOString():null;
 try{
  const payload={p_title:title,p_description:description||null,p_task_type:type,p_priority:priority,p_due_at:dueAt,p_assignee_ids:assignees};
  let result;
  if(taskId)result=await sb.rpc('update_household_task',{p_task_id:taskId,...payload});
  else result=await sb.rpc('create_household_task',{p_household_id:household.id,...payload});
  if(result.error)throw result.error;
  closeModal();
  msg(taskId?'تم تحديث المهمة':'تم إنشاء المهمة وإسنادها');
  await loadHouseholdTasks();
 }catch(e){
  msg('تعذر حفظ المهمة: '+(e.message||'خطأ غير معروف'));
 }
}
async function updateTaskAssignment(assignmentId,status){
 if(!['new','in_progress','completed'].includes(status))return;
 try{
  const {error}=await sb.rpc('update_household_task_assignment',{p_assignment_id:assignmentId,p_status:status,p_progress_note:null});
  if(error)throw error;
  msg('تم تحديث حالة المهمة');
  await loadHouseholdTasks();
 }catch(e){
  msg('تعذر تحديث الحالة: '+e.message);
  await loadHouseholdTasks();
 }
}
async function deleteHouseholdTask(taskId){
 if(!canManageTasks())return msg('لا تملك صلاحية حذف المهام');
 if(!confirm('هل تريد حذف هذه المهمة وجميع تكليفاتها؟'))return;
 try{
  const {error}=await sb.rpc('delete_household_task',{p_task_id:taskId});
  if(error)throw error;
  msg('تم حذف المهمة');
  await loadHouseholdTasks();
 }catch(e){
  msg('تعذر حذف المهمة: '+e.message);
 }
}

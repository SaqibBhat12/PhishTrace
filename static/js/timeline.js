(()=>{
  'use strict';
  const category=document.getElementById('timeline-category-filter');
  const severity=document.getElementById('timeline-severity-filter');
  const reset=document.getElementById('timeline-filter-reset');
  const rows=[...document.querySelectorAll('.timeline li[data-category]')];
  if(!category||!severity)return;
  const apply=()=>{
    for(const row of rows){
      const matchesCategory=!category.value||row.dataset.category===category.value;
      const matchesSeverity=!severity.value||row.dataset.severity===severity.value;
      row.hidden=!(matchesCategory&&matchesSeverity);
    }
  };
  category.addEventListener('change',apply);severity.addEventListener('change',apply);
  reset?.addEventListener('click',()=>{category.value='';severity.value='';apply();});
})();

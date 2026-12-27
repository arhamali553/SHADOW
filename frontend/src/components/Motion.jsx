import { useEffect, useLayoutEffect, useRef } from 'react';
import { useLocation } from 'react-router-dom';

const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const ease = 'cubic-bezier(.2,.75,.22,1)';
const visible = el => {
  const box = el.getBoundingClientRect();
  return !reduced.matches && !document.hidden && box.bottom > 0 && box.top < innerHeight;
};

export function Counter({value}) {
  const node = useRef(null), current = useRef(0);
  useLayoutEffect(() => {
    const el = node.current, end = Number(value), from = current.current;
    if (!Number.isFinite(end)) return;
    const start = performance.now();
    const decimals = Math.min(8,String(value).split('.')[1]?.length || 0);
    let frame;
    function tick(now) {
      const t = Math.min(1, Math.max(0,(now-start)/350));
      if (t === 1 || reduced.matches || document.hidden || end === from) {
        current.current = end;
        el.textContent = String(value);
        return;
      }
      current.current = from + (end-from)*(1-(1-t)**3);
      el.textContent = current.current.toFixed(decimals);
      frame = requestAnimationFrame(tick);
    }
    tick(visible(el) ? start : start+350);
    return () => cancelAnimationFrame(frame);
  },[value]);
  return <span role="group" aria-label={String(value)}><span aria-hidden="true" ref={node}>{value}</span></span>;
}

export function useIndicator(active) {
  const ref = useRef(null);
  useLayoutEffect(() => {
    const group = ref.current;
    if (!group) return;
    const selected = group.querySelector('[aria-pressed=true]');
    if (!selected) return;
    function place() {
      group.style.setProperty('--x', selected.offsetLeft+'px');
      group.style.setProperty('--y', selected.offsetTop+'px');
      group.style.setProperty('--w', selected.offsetWidth+'px');
      group.style.setProperty('--h', selected.offsetHeight+'px');
    }
    place();
    const observer = new ResizeObserver(place);
    observer.observe(group);
    for (const button of group.children) observer.observe(button);
    return () => observer.disconnect();
  },[active]);
  return ref;
}

export function useRows(items) {
  const ref = useRef(null), last = useRef(new Map());
  useLayoutEffect(() => {
    const rows = ref.current?.rows;
    const next = new Map();
    if (rows && rows.length <= 150 && !reduced.matches) {
      const positions = Array.from(rows, row => [row,row.offsetTop]);
      for (const [row,y] of positions) {
        const old = last.current.get(row.dataset.id);
        if (old && old.y !== y && visible(row)) {
          const dy = old.y-y + (parseFloat(getComputedStyle(row).translate.split(' ')[1]) || 0);
          old.animation?.cancel();
          const animation = row.animate({translate:['0 '+dy+'px','0 0']},{duration:220,easing:ease});
          next.set(row.dataset.id,{y,animation});
        } else next.set(row.dataset.id,{y,animation:old?.animation});
      }
    }
    last.current=next;
  },[items]);
  return ref;
}

export function Motion() {
  const {pathname} = useLocation();
  const previous = useRef(history.state?.idx ?? 0);
  useLayoutEffect(() => {
    const index = history.state?.idx ?? 0;
    const dir = index < previous.current ? -1 : 1;
    previous.current = index;
    const page = document.querySelector('.layout-main > :first-child, .hero, .auth-card');
    if (page && visible(page)) {
      const a = page.animate({translate:[dir*14+'px 0','0 0'],opacity:[.78,1]},{duration:210,easing:ease});
      return () => a.cancel();
    }
  },[pathname]);
  useEffect(() => {
    const fine = matchMedia('(hover:hover) and (pointer:fine)');
    let frame, current;
    function clear() {
      cancelAnimationFrame(frame);
      if (current) {
        for (const key of ['--mx','--my','--glow']) current.style.removeProperty(key);
        current=null;
      }
    }
    function move(e) {
      if (reduced.matches || !fine.matches || e.pointerType==='touch') return clear();
      const el=e.target.closest('.feature-card,.metric,.hero-actions .btn-primary');
      if (el!==current) clear();
      if (!el) return;
      current=el;
      cancelAnimationFrame(frame);
      frame=requestAnimationFrame(()=>{
        const b=el.getBoundingClientRect(), x=e.clientX-b.left, y=e.clientY-b.top;
        if(el.matches('.btn-primary')) {
          el.style.setProperty('--mx', (x/b.width-.5)*7+'px');
          el.style.setProperty('--my', (y/b.height-.5)*6+'px');
        } else el.style.setProperty('--glow',x+'px '+y+'px');
      });
    }
    document.addEventListener('pointermove',move);
    document.documentElement.addEventListener('pointerleave',clear);
    reduced.addEventListener('change',clear);
    return ()=>{
      clear();
      document.removeEventListener('pointermove',move);
      document.documentElement.removeEventListener('pointerleave',clear);
      reduced.removeEventListener('change',clear);
    };
  },[]);
  return null;
}

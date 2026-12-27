// Decorative product mark, rendered entirely with local vectors.
export default function ShieldArt() {
  const crest = 'M260 68 Q319 107 390 118 V205 Q390 319 260 385 Q130 319 130 205 V118 Q201 107 260 68Z';
  return <svg className="shield-art" viewBox="0 0 520 460" aria-hidden="true" fill="none">
    <defs>
      <linearGradient id="glass" x2=".9" y2="1">
        <stop stopColor="#66ffcf"/><stop offset=".38" stopColor="#078864"/><stop offset="1" stopColor="#04272b"/>
      </linearGradient>
      <linearGradient id="edge" x2=".8" y2="1">
        <stop stopColor="white"/><stop offset=".45" stopColor="#32efb8"/><stop offset=".78" stopColor="#0e886e"/><stop offset="1" stopColor="#99ffdf"/>
      </linearGradient>
      <pattern id="mesh" width="14" height="14" patternUnits="userSpaceOnUse"><circle cx="7" cy="7" r=".95" fill="#caffee" opacity=".4"/></pattern>
      <radialGradient id="aura"><stop stopColor="#00e699" stopOpacity=".32"/><stop offset="1" stopColor="#00e699" stopOpacity="0"/></radialGradient>
    </defs>
    <ellipse cx="260" cy="230" rx="260" ry="230" fill="url(#aura)"/>
    <g stroke="currentColor">
      {[178,198,217].map((r,i)=><circle key={r} cx="260" cy="230" r={r} opacity=".28" strokeDasharray={i===1?'1 7':undefined} strokeWidth={i===1?5:1}/>)}
      {[0,60,120,180,240,300].map(a=><g key={a} transform={'rotate('+a+' 260 230)'}>
        <path d="M28 230H96" opacity=".5"/><circle cx="43" cy="230" r="4" fill="currentColor"/><circle cx="43" cy="230" r="10" opacity=".35"/>
      </g>)}
    </g>
    <g className="crest">
      {[1.12,1.06,1].map((s,i)=><path key={s} d={crest} transform={'translate(260 230) scale('+s+') translate(-260 -230)'} stroke="url(#edge)" opacity={[.22,.46,1][i]} fill={i===2?'url(#glass)':'none'} strokeWidth={i===2?3:1}/> )}
      <path d={crest} transform="translate(26 23) scale(.9)" fill="#053e36" stroke="url(#edge)" strokeWidth="2"/>
      <path d="M260 85V369Q143 307 143 207V129Q208 118 260 85" fill="url(#glass)" opacity=".67"/>
      <path d={crest} fill="url(#mesh)"/>
      <path d="M203 221l39 39 79-83" stroke="#d4fff0" strokeWidth="20" strokeLinecap="round" strokeLinejoin="round"/>
    </g>
  </svg>
}

import { useEffect, useMemo, useRef, useState } from 'react';
import styles from './Setup.module.css';

export default function ImagePicker({ id, label, value, images, onChange, disabled }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(-1);
  const root = useRef(null);
  const input = useRef(null);
  const activeOption = useRef(null);
  const listId = `${id}-options`;
  const options = useMemo(() => [...new Set(images.map(image => typeof image === 'string'
    ? image : image?.reference || image?.tag || image?.id).filter(reference => typeof reference === 'string' && reference))], [images]);
  const matches = options.filter(reference => reference.toLowerCase().includes(query.toLowerCase()));
  const expanded = open && !disabled;

  const close = () => {
    setOpen(false);
    setActiveIndex(-1);
  };
  const browse = (direction = 1) => {
    setQuery('');
    setOpen(true);
    const selected = options.indexOf(value);
    setActiveIndex(selected >= 0 ? selected : direction > 0 ? 0 : options.length - 1);
  };
  const choose = reference => {
    if (disabled) return;
    onChange(reference);
    close();
    input.current?.focus();
  };

  useEffect(() => {
    if (disabled) close();
  }, [disabled]);

  useEffect(() => {
    setActiveIndex(-1);
  }, [options]);

  useEffect(() => {
    if (!expanded) return undefined;
    const dismiss = event => {
      if (!root.current?.contains(event.target)) close();
    };
    document.addEventListener('pointerdown', dismiss);
    return () => document.removeEventListener('pointerdown', dismiss);
  }, [expanded]);

  useEffect(() => {
    if (expanded) activeOption.current?.scrollIntoView({ block: 'nearest' });
  }, [expanded, activeIndex]);

  const keyDown = event => {
    if (disabled || event.nativeEvent.isComposing) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const direction = event.key === 'ArrowDown' ? 1 : -1;
      if (!expanded) browse(direction);
      else setActiveIndex(current => matches.length ? Math.max(0, Math.min(matches.length - 1,
        current < 0 ? (direction > 0 ? 0 : matches.length - 1) : current + direction)) : -1);
    } else if (event.key === 'Enter' && expanded) {
      event.preventDefault();
      if (matches[activeIndex] !== undefined) choose(matches[activeIndex]);
      else close();
    } else if (event.key === 'Escape' && expanded) {
      event.preventDefault();
      event.stopPropagation();
      close();
    } else if (event.key === 'Tab') close();
  };

  return <div ref={root} className={styles.imagePicker} onBlur={event => {
    if (!event.currentTarget.contains(event.relatedTarget)) close();
  }}>
    <div className={styles.imagePickerInput}>
      <input ref={input} id={id} role="combobox" aria-autocomplete="list" aria-expanded={expanded}
        aria-controls={expanded ? listId : undefined}
        aria-activedescendant={expanded && matches[activeIndex] !== undefined ? `${listId}-${activeIndex}` : undefined}
        autoComplete="off" value={value} disabled={disabled} placeholder="my-project-dev"
        onKeyDown={keyDown} onChange={event => {
          onChange(event.target.value);
          setQuery(event.target.value);
          setActiveIndex(-1);
          setOpen(true);
        }} />
      <button type="button" disabled={disabled} aria-label="Browse all local images" aria-haspopup="listbox"
        aria-expanded={expanded} aria-controls={expanded ? listId : undefined}
        onClick={() => {
          if (expanded && query === '') close();
          else browse();
          input.current?.focus();
        }}><span aria-hidden="true">▾</span></button>
    </div>
    {expanded && <div className={styles.imagePickerPopup} onMouseDown={event => event.preventDefault()}>
      <ul id={listId} role="listbox" aria-label={`${label} suggestions`} className={styles.imagePickerOptions}>
        {matches.map((reference, index) => <li key={reference} id={`${listId}-${index}`} role="option"
          ref={activeIndex === index ? activeOption : undefined} aria-selected={activeIndex === index}
          onClick={() => choose(reference)}>{reference}</li>)}
      </ul>
      {matches.length === 0 && <p role="status">{options.length ? 'No matching images. You can enter a name.' : 'No local images available. You can enter a name.'}</p>}
    </div>}
  </div>;
}

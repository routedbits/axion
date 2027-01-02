// Navigation that mdBook does not have: sections on the right, names of the neighboring pages,
// and a search field that looks like one. Without it, the pages work as well.
(() => {
    const make = (tag, props = {}, ...children) => {
        const e = Object.assign(document.createElement(tag), props);
        e.append(...children);
        return e;
    };
    const main = document.querySelector('.content main');
    if (!main) return;

    // The logo leads to the first page.
    const title = document.querySelector('.menu-title');
    if (title) {
        const home = make('a', { href: path_to_root + 'index.html' });
        home.innerHTML = '<svg viewBox="12 -2 22 14" aria-hidden="true" fill="none" stroke-width="2" stroke-linecap="round">' +
            '<path stroke="#3b82f6" d="M15 1C18.5 1 20.5 3 21.6 4M24.4 6C25.5 7 27.5 9 31 9"/>' +
            '<path stroke="#e6edf3" d="M15 9C18.5 9 20.5 7 21.6 6M24.4 4C25.5 3 27.5 1 31 1"/>' +
            '<circle cx="23" cy="5" r="1.6" fill="#3b82f6" stroke="none"/></svg>';
        home.append(make('span', { textContent: title.textContent.trim() }));
        home.setAttribute('aria-label', 'axion, first page of the manual');
        title.replaceChildren(home);
    }

    const dark = document.getElementById('mdbook-theme-navy');
    if (dark) dark.textContent = 'Dark';

    const search = document.getElementById('mdbook-search-toggle');
    if (search) search.append(make('span', { textContent: 'Search' }), make('kbd', { textContent: '/' }));

    // What is typed and what is answered are hard to tell apart in a transcript.
    document.querySelectorAll('.content pre > code').forEach(code => {
        const pre = code.parentElement;
        if (code.matches('.language-axion, .language-yaml')) pre.classList.add('config');
        if (/[\u2500-\u257f\u25b6\u25c0\u25bc\u25b2]/.test(code.textContent)) pre.classList.add('drawing');
        if (/language-(axion|yaml|sh)/.test(code.className)) return;
        const text = code.textContent;
        const found = code.querySelector('mark'); // words of a search, which would be lost
        // A statement at the start means a part of a configuration, without a prompt.
        if (/^[\w-][^\n>#]*\{\n/.test(text)) return pre.classList.add('config');
        if (found) return;
        code.replaceChildren(...text.split(/(?<=\n)/).flatMap(line => {
            const [, prompt, typed] = line.match(/^((?:[\w-]+@[\w.-]+|axion)[>#] ?)(.*\n?)$/) || [];
            if (!prompt) return [line];
            return [make('span', { className: 'prompt', textContent: prompt }), make('span', { className: 'typed', textContent: typed })];
        }));
    });

    // Long statements in tables may continue on the next line after each alternative.
    document.querySelectorAll('.content td code').forEach(code => {
        if (code.querySelector('mark')) return;
        const parts = code.textContent.split(/(?<=\|)/);
        if (parts.length > 2) code.replaceChildren(...parts.flatMap(p => [p, make('wbr')]));
    });

    const headings = [...main.querySelectorAll('h2[id]')];
    if (headings.length > 1) {
        const items = headings.map(h => make('li', {}, make('a', { href: '#' + h.id, textContent: h.textContent })));
        const nav = make('nav', { className: 'outline' }, make('h2', { textContent: 'On this page' }), make('ol', {}, ...items));
        nav.setAttribute('aria-label', 'On this page');
        main.after(nav);
        let waiting = false;
        const mark = () => {
            waiting = false;
            const atEnd = innerHeight + scrollY >= document.documentElement.scrollHeight - 4;
            const passed = headings.filter(h => h.getBoundingClientRect().top < 120).length;
            const now = atEnd && scrollY > 0 ? items.length - 1 : passed - 1;
            items.forEach((li, i) => {
                li.classList.toggle('current', i === now);
                if (i === now) li.firstChild.setAttribute('aria-current', 'location');
                else li.firstChild.removeAttribute('aria-current');
            });
        };
        const later = () => { if (!waiting) { waiting = true; requestAnimationFrame(mark); } };
        addEventListener('scroll', later, { passive: true });
        addEventListener('resize', later);
        mark();
    }

    document.querySelectorAll('.mobile-nav-chapters').forEach(a => {
        const page = [...document.querySelectorAll('#mdbook-sidebar a')].find(x => x.href === a.href);
        if (!page) return;
        const name = make('span', { textContent: page.textContent.trim() });
        a.classList.contains('next') ? a.prepend(name) : a.append(name);
        a.setAttribute('aria-label', (a.classList.contains('next') ? 'Next page: ' : 'Previous page: ') + name.textContent);
    });
})();

// Colors for the configuration language, which highlight.js does not know.
(() => {
    if (!window.hljs) return;
    hljs.registerLanguage('axion', () => ({
        contains: [
            hljs.HASH_COMMENT_MODE,
            hljs.C_BLOCK_COMMENT_MODE,
            hljs.QUOTE_STRING_MODE,
            { className: 'number', begin: /\b\d[\w.:\/]*|\b[0-9a-f]+:[0-9a-f:.]+(\/\d+)?|::[0-9a-f:.]*(\/\d+)?/ },
            { className: 'keyword', begin: /^[a-z][a-z0-9-]*/ }, // the top of the hierarchy
            { className: 'attr', begin: /^[ \t]+[a-z][a-z0-9-]*/ },
        ],
    }));
    document.querySelectorAll('code.language-axion').forEach(block => {
        block.textContent = block.textContent; // as it was before the first attempt
        hljs.highlightBlock(block);
    });
})();

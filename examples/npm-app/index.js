const express = require('express');
const lodash = require('lodash');
const request = require('request');

express()
  .get('/', (_req, res) => request('https://example.com').pipe(res))
  .get('/names', (_req, res) => res.json(lodash.uniq(['a', 'b', 'a'])))
  .listen(8080);

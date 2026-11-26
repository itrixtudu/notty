'use strict';

const fs = require('node:fs');
const path = require('node:path');

module.exports = function imageInspectionPath(root) {
  const bin = path.join(root, 'image-inspection-bin');
  fs.mkdirSync(bin, { mode: 0o700 });
  fs.writeFileSync(path.join(bin, 'docker'), [
    '#!/bin/sh',
    'if [ "$1 $2" = "image inspect" ]; then',
    '  printf \'%s\\n\' \'{"Env":["HOME=/home/notty"],"User":"notty"}\'',
    'else',
    '  printf \'unexpected Docker call: %s\\n\' "$*" >&2',
    '  exit 99',
    'fi',
    '',
  ].join('\n'), { mode: 0o700 });
  return `${bin}:${process.env.PATH}`;
};

/**
 * Well-known names that typosquatters imitate. Used only to phrase a question
 * ("did you mean …?"), never as proof, so completeness matters less than
 * avoiding false alarms.
 */
export const POPULAR_PACKAGES: Readonly<Record<string, readonly string[]>> = {
  npm: 'react react-dom lodash express axios chalk commander moment request debug async uuid typescript webpack eslint prettier jest mocha vue next nuxt angular jquery bootstrap dotenv cors body-parser mongoose mongodb mysql mysql2 pg redis ioredis socket.io ws graphql apollo-server dayjs date-fns rxjs redux react-redux react-router react-router-dom styled-components tailwindcss postcss autoprefixer sass node-sass babel-core babel-loader css-loader style-loader vite rollup esbuild terser nodemon cross-env rimraf glob minimist yargs inquirer ora semver fs-extra node-fetch got superagent cheerio puppeteer playwright cypress electron ethers web3 crypto-js bcrypt bcryptjs jsonwebtoken passport helmet winston pino bluebird underscore ramda immutable classnames prop-types zod joi ajv validator colors discord.js telegraf firebase aws-sdk stripe'.split(
    ' ',
  ),
  pypi: 'requests numpy pandas flask django scipy matplotlib boto3 botocore urllib3 setuptools pip wheel six python-dateutil pyyaml certifi idna charset-normalizer click jinja2 markupsafe werkzeug itsdangerous sqlalchemy psycopg2 pymysql redis celery cryptography pyjwt paramiko beautifulsoup4 lxml selenium scrapy pillow opencv-python tensorflow torch torchvision keras scikit-learn seaborn plotly jupyter notebook ipython pytest tox coverage black flake8 pylint mypy isort poetry virtualenv fastapi uvicorn gunicorn starlette pydantic aiohttp httpx websockets attrs rich tqdm colorama loguru python-dotenv openai transformers huggingface-hub langchain discord.py web3 psutil pyinstaller ansible'.split(
    ' ',
  ),
  cargo:
    'serde serde_json serde_derive tokio rand libc syn quote proc-macro2 log regex clap anyhow thiserror lazy_static once_cell bitflags hyper reqwest futures bytes chrono time uuid tracing rayon crossbeam num-traits itertools parking_lot base64 sha2 url http axum actix-web diesel sqlx rustls openssl ring'.split(
      ' ',
    ),
  nuget:
    'newtonsoft.json serilog automapper dapper moq xunit nunit fluentvalidation mediatr polly nlog log4net restsharp entityframework castle.core stackexchange.redis swashbuckle.aspnetcore humanizer bogus fluentassertions'.split(
      ' ',
    ),
};

/** Damerau–Levenshtein distance of at most one. */
export function isNearMiss(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  const [restA, restB] = [a.slice(i), b.slice(i)];
  return (
    restA.slice(1) === restB.slice(1) || // substitution
    restA.slice(1) === restB || // deletion
    restA === restB.slice(1) || // insertion
    (restA.length > 1 &&
      restA[0] === restB[1] &&
      restA[1] === restB[0] &&
      restA.slice(2) === restB.slice(2)) // transposition
  );
}

/** The well-known package a name could be mistaken for. */
export function imitatedPackage(ecosystem: string, name: string): string | null {
  const popular = POPULAR_PACKAGES[ecosystem];
  if (!popular || popular.includes(name)) return null;
  const strip = (n: string) => n.replace(/[-_.]/g, '');
  return (
    popular.find(
      (p) =>
        p.length >= 5 &&
        ((isNearMiss(name, p) && name.length >= 5) || (strip(name) === strip(p) && name !== p)),
    ) ?? null
  );
}

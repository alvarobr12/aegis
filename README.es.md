<div align="center">

<img src="docs/img/hero.webp" width="100%" alt="AEGIS. Un agente ataca tu aplicación. Otro la defiende.">

<br>

[Empezar](#empezar) · [Cómo funciona](#cómo-funciona) · [Órdenes](#órdenes) · [Modelos](#modelos-de-ia) · [Seguridad](#seguridad-y-alcance)

[English](README.md) · **Español**

</div>

**AEGIS encuentra los agujeros de tu proyecto web local, los demuestra y los cierra.** El Red Team ataca con peticiones HTTP reales, el Blue Team corrige el código y AEGIS hace de árbitro: repite cada ataque por su cuenta y solo cuenta lo que consigue reproducir.

Al final tienes una nota de 0 a 100, la prueba de cada vulnerabilidad y los cambios listos para copiar a tu proyecto. **Tu código no se toca hasta que tú lo digas.**

## Empezar

Necesitas Python 3.11 o superior y [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/alvarobr12/aegis.git
cd aegis
uv venv --python 3.11
source .venv/bin/activate
uv pip install -e .
aegis
```

En Windows, actívalo con `.venv\Scripts\activate`; para tener el aislamiento completo usa [WSL2](https://learn.microsoft.com/windows/wsl/install) y sigue los pasos de Linux. En Linux instala también bubblewrap (`sudo apt install bubblewrap`), que encierra la aplicación atacada en su copia.

Ya dentro, conecta una IA y pulsa Intro para atacar la app de prueba incluida:

```
/connect deepseek TU_CLAVE
/engage
```

Con tu propio proyecto, basta con decirle la carpeta:

```bash
aegis ./mi-app
```

AEGIS averigua solo cómo se instala, se compila y se arranca tu proyecto. Siempre que puede lo pone en marcha como en producción, para no tomar por vulnerabilidades los avisos de un servidor de desarrollo. Si no acierta, díselo con `/set command`.

## Cómo funciona

1. **Ataque.** El Red Team analiza el código, explora la aplicación y busca vulnerabilidades: control de acceso roto (ver datos de otros usuarios), inyecciones (SQL, comandos y plantillas), XSS, SSRF, secretos expuestos, mala configuración y fallos de lógica de negocio, como alterar un precio o saltarse un paso. Para registrar una vulnerabilidad tiene que aportar las peticiones que la demuestran.
2. **Comprobación.** Una IA puede equivocarse, así que AEGIS reproduce el ataque por su cuenta, sin IA y con una sesión limpia. Si vuelve a funcionar, la vulnerabilidad está demostrada y baja la nota. Si no, queda como sospecha y no cuenta. Según el tipo, también puede verificar en un navegador real, si encuentra Chrome, que el código inyectado se ejecuta (XSS) o repetir la petición con otra cuenta para confirmar que accede a datos ajenos.
3. **Defensa.** El Blue Team localiza la causa en el código y la corrige. Trabaja en una copia, no en tu proyecto.
4. **Repetición.** AEGIS reinicia la aplicación con el parche y reproduce otra vez el ataque, para ver si la vulnerabilidad sigue abierta. También comprueba que el uso normal no ha cambiado: si el parche lo rompe, no cuenta.
5. **Rodeo.** El Red Team busca variantes del ataque que esquiven el parche. Si encuentra una, la vulnerabilidad se reabre y el Blue Team tiene que volver a corregirla. El ciclo se repite hasta que no quede nada abierto o se acaben las rondas.

Una vulnerabilidad está **abierta** mientras el ataque funciona, y **corregida** cuando deja de funcionar tras reiniciar la aplicación con los cambios.

> [!NOTE]
> Los cambios se prueban sobre una copia. Solo llegan a tu carpeta si usas `/apply`, que antes guarda los originales.

### Después del combate

```
/apply     copia los arreglos a tu proyecto
/check     repite los ataques contra tu proyecto, para confirmar que ya no funcionan
```

`/check` mira tu código real, no la copia: antes de `/apply`, las vulnerabilidades salen abiertas. No busca otras nuevas, y también sirve más adelante, para asegurarte de que una antigua no ha vuelto.

### La nota

Se parte de 100 y cada vulnerabilidad abierta resta según su gravedad: **crítica −40**, **alta −25**, **media −12**, **baja −5**.

<img src="docs/img/score.svg" width="100%" alt="Letras según la nota: F desde 0, D desde 30, C desde 50, B desde 70, A desde 85, A+ desde 95">

La F es un suspenso. Con algo abierto, la nota máxima es A. Un 100 significa que no queda abierto nada de lo que se encontró, no que la aplicación sea invulnerable. Si el ataque se corta antes de tiempo, el combate queda sin nota.

## La terminal

Puedes usar órdenes o pedir las cosas con tus palabras: «ataca mi proyecto a fondo», «explícame la segunda vulnerabilidad», «conéctate a DeepSeek».

<img src="docs/img/cli.webp" width="100%" alt="La terminal de AEGIS al abrirse, con el escudo, el objetivo elegido y las primeras órdenes">

<img src="docs/img/cli-combat.webp" width="100%" alt="Un combate en la terminal: nota 60, una vulnerabilidad crítica abierta y el Blue Team corrigiendo app.py">

### Órdenes

| Orden | Qué hace |
|---|---|
| `/engage [objetivo] [modo]` | Ataca y defiende tu proyecto |
| `/target <carpeta>` | Elige qué proyecto analizar |
| `/web` | Abre el panel en el navegador |
| `/findings [número]` | Las vulnerabilidades. Con un número, una en detalle |
| `/patches` | Los cambios que propone el Blue Team |
| `/apply` | Copia esos cambios a tu proyecto |
| `/check` | Repite los ataques, sin combate nuevo |
| `/report` | Abre el informe completo |

<details>
<summary><b>Ajustes y ayuda</b></summary>

<br>

| Orden | Qué hace |
|---|---|
| `/connect [proveedor] [clave]` | Conecta una IA |
| `/model [id]` | Elige el modelo del proveedor |
| `/set [ajuste] [valor]` | Cambia el modo, el esfuerzo… |
| `/set command <comando>` | Dile a AEGIS cómo arranca tu proyecto |
| `/set real_services yes` | Deja que la app use sus servicios externos. Solo si son de prueba |
| `/doctor` | Comprueba que todo está listo |
| `/help` `/clear` `/quit` | Ayuda, limpiar y salir |

</details>

Hay tres modos: `quick`, `normal` y `deep`. Cuanto más insiste, más encuentra, más tarda y más gasta.

## La web y el informe

`/web` abre un panel local donde puedes lanzar el combate, seguirlo, copiar los cambios a tu proyecto y repetir los ataques.

<img src="docs/img/web.webp" width="100%" alt="La web al terminar el combate: nota 100, el relato y la vulnerabilidad corregida">

Cada combate guarda en `.aegis_runs/` un informe HTML, que se abre sin conexión y se puede imprimir, y otro JSON. Cada vulnerabilidad lleva un repetidor independiente —un `replay.py` que solo necesita la librería estándar y un `replay.sh` de curl a secas— para que cualquiera relance la prueba contra su propia versión y vea si sigue abierta o ya está corregida.

<sub>Las capturas son de una demostración: los agentes siguen un guion, no un modelo real.</sub>

## Modelos de IA

| Proveedor | Conectar | Variable de entorno |
|---|---|---|
| DeepSeek | `/connect deepseek CLAVE` | `DEEPSEEK_API_KEY` |
| NEAR AI | `/connect near CLAVE` | `NEARAI_API_KEY` |
| Ollama, en local | `/connect ollama` | No necesita clave |
| LM Studio, en local | `/connect lmstudio` | No necesita clave |
| Cualquier otro, vía API de OpenAI | `/connect openai URL CLAVE MODELO` | No usa |

La clave se guarda en `~/.aegis/config.json`, que solo puede leer tu usuario, y se recuerda la próxima vez. `/connect forget` borra todas las guardadas. Si la variable de entorno ya existe, basta con `/connect proveedor`. Para cambiar de modelo, `/model ID`. Tiene que admitir llamadas a herramientas.

Un pentest solo sirve si el modelo no se niega a atacar tu objetivo autorizado. Si un modelo se niega, AEGIS te lo avisa para que cambies a otro proveedor.

Muchos otros servicios usan la misma API que OpenAI. Para conectar uno hacen falta su dirección, tu clave y el modelo. Con la propia OpenAI sería `/connect openai https://api.openai.com/v1 CLAVE MODELO`. Si el servicio está en tu ordenador, no hace falta clave.

## Seguridad y alcance

> [!WARNING]
> Usa AEGIS solo con proyectos tuyos o para los que tengas permiso. Los ataques son reales.

- **Solo proyectos locales.** AEGIS pone en marcha una copia de tu proyecto en tu equipo y ataca esa copia, nunca una web de internet. Si es un WordPress, crea un sitio desechable; necesita PHP.
- **Servicios externos.** La copia usa claves falsas en lugar de las de tu `.env`. Si la app no funciona sin un servicio externo, AEGIS se para y te avisa. Con `/set real_services yes` usa tus claves de verdad y tiene internet: actívalo solo con servicios de prueba.
- **Bases de datos.** Si tu app usa una base de datos instalada en tu equipo, los ataques pueden cambiar o borrar sus datos. Usa una de prueba.
- **Aislamiento.** En macOS, y en Linux con [bubblewrap](https://github.com/containers/bubblewrap), la app no tiene internet y solo puede escribir en su copia y en carpetas temporales o de caché. En Windows, y en Linux sin bubblewrap, no hay aislamiento, y una clave escrita en el código podría usarse de verdad. En Windows puedes tenerlo con [WSL2](https://learn.microsoft.com/windows/wsl/install) y bubblewrap. En ningún caso uses AEGIS con código en el que no confíes.
- **Lo que ve la IA.** Tu código y las respuestas de la app. AEGIS tapa antes las claves que reconoce. Con Ollama o LM Studio, nada de eso sale de tu equipo.
- **Límites.** Ninguna IA es infalible: puede pasar por alto vulnerabilidades o dejarse engañar por el texto de una página. Revisa los cambios antes de usarlos.

La app de prueba es vulnerable a propósito: no la expongas en una red.

<details>
<summary><b>¿Atascado con la app de prueba?</b></summary>

<br>

`POST /api/login` construye su consulta SQL concatenando texto. Un usuario como `admin' --` te deja entrar como administrador sin contraseña.

</details>

<details>
<summary><b>Estructura del proyecto</b></summary>

<br>

```
aegis/
├── orchestrator.py          el combate, fase a fase
├── events.py                avisos del combate a la terminal y la web
├── agents/                  Red Team, Blue Team y sus herramientas
├── evidence.py              repite los ataques y decide si son reales
├── markup.py                distingue el código que se ejecuta del texto que solo se ve
├── catalog.py  scoring.py   familias de vulnerabilidades y nota
├── target/                  arranque y aislamiento de la aplicación local
├── results.py  report.py    informes, copiar cambios y repetir ataques
├── replay.py                guiones para repetir un ataque sin AEGIS
├── llm.py  providers.py     conexión con los modelos
├── config.py  settings.py   configuración y lo que se recuerda
├── cli.py  shell.py         órdenes y terminal interactiva
├── assistant.py             copiloto
├── dashboard.py  views.py   combate y resultados en la terminal
├── screen.py  console.py    pantalla completa y salida de texto
├── anim.py  scene.py        escudo y escena animada
├── pixels.py  theme.py      rótulos, colores y vocabulario
├── practice/test-app/       la app de prueba incluida
└── web/                     servidor y panel web
```

</details>

<div align="center">

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/img/end.still.webp">
  <img src="docs/img/end.webp" width="100%" alt="El escudo de AEGIS">
</picture>

<sub>Hecho por <a href="https://github.com/alvarobr12">Álvaro Blanca</a> · <a href="LICENSE">Licencia MIT</a></sub>
</div>

# Sistema multiagente de ciberseguridad con modelos locales

Prototipo de **arquitectura agéntica** que analiza la postura de ciberseguridad de una organización usando **modelos de lenguaje locales** con [Ollama](https://ollama.com). Combina **RAG**, **herramientas (tool calling)** y **guardrails contra inyección de prompts**, y compara de forma medible **1 agente frente a 2 agentes especializados** en calidad y costo.

> Los datos sensibles nunca salen de la organización: todo el procesamiento ocurre en el equipo local.

---

## Qué hace

- **Dos agentes con roles separados**
  - **Analista de amenazas:** recolecta evidencia con herramientas (logs SSH, uso de IA no aprobada, inyección de prompts y rendimiento de las soluciones de seguridad).
  - **Auditor de riesgos:** prioriza los riesgos y fundamenta las recomendaciones con RAG sobre políticas internas y playbooks.
- **RAG local** con TF-IDF, sin dependencias externas.
- **5 herramientas:** `analizar_logs`, `revisar_uso_ia`, `detectar_inyeccion_prompt`, `revisar_rendimiento_soluciones` y `buscar_conocimiento`.
- **Guardrails:** el contenido recuperado se trata como datos, se bloquean documentos con inyección indirecta y cada agente solo usa sus propias herramientas (mínimo privilegio).
- **Evaluación automática:** rúbrica de hallazgos esperados, **LLM como juez** y costo (tokens, tiempo, energía en COP y equivalente en una API de nube).

## Arquitectura

```
 Fuentes de datos ──► Ingesta (normalización, anonimización de PII) ──► Conocimiento (RAG)
                                        │
                                        ▼
                         Orquestador (planifica y consolida)
                                        │
        ┌─────────────┬─────────────┬───┴─────────┬─────────────┐
        ▼             ▼             ▼             ▼             ▼
   Analista de   Gobernanza    Seguridad de   Rendimiento    Auditor /
   amenazas      de uso de IA  agentes        de soluciones  Reportero
        └─────────────┴──── Herramientas / MCP ───────────────────┘
```

El prototipo implementa una parte de esta arquitectura: el **Analista de amenazas** (que agrupa las funciones de análisis) y el **Auditor de riesgos**, y los compara con un **agente único** que hace todo. Para ver la arquitectura completa ejecuta `python ciberseguridad_multiagente.py --arquitectura`.

## Resultados

Ejecución con `qwen2.5:3b` en Google Colab (GPU T4):

| Métrica | 1 agente | 2 agentes |
|---|---|---|
| Cobertura de la rúbrica | 46 % | **73 %** |
| Nota del juez LLM (1-10) | 7.0 | **7.7** |
| Llamadas al LLM | 5 | **4** |
| Tokens totales | 10.768 | **8.232** |
| Tiempo (s) | 150,4 | **46,1** |
| Energía local (COP) | $5,95 | **$1,82** |
| Equivalente en API de nube (COP) | $212 | $258 |

**Conclusiones**

- Separar roles mejora la cobertura de la rúbrica en **27 puntos porcentuales**.
- La versión con 2 agentes usa **0,8x tokens y 0,3x tiempo** frente a un agente único: los prompts son más cortos y enfocados, algo que ayuda mucho a los modelos locales pequeños.
- Con modelos locales el costo por informe es solo la energía (**~$1,82 COP**), frente a ~$258 COP en una API de nube.

El informe completo, con los textos generados por cada sistema, está en [`resultados/informe_comparacion.md`](resultados/informe_comparacion.md).

## Cómo ejecutarlo

### Opción 1: Google Colab

1. Abre [`reto_multiagente_ciberseguridad.ipynb`](reto_multiagente_ciberseguridad.ipynb) en Colab.
2. Ve a **Entorno de ejecución → Cambiar tipo de entorno → GPU T4**.
3. Ejecuta las celdas en orden: instalan Ollama, descargan el modelo y corren la comparación.

### Opción 2: Local

Requisitos: Python 3.9+ (solo librería estándar) y [Ollama](https://ollama.com).

```bash
ollama pull qwen2.5:3b

python ciberseguridad_multiagente.py                    # corre la comparación
python ciberseguridad_multiagente.py --arquitectura     # muestra la arquitectura
python ciberseguridad_multiagente.py --modelo llama3.1:8b
python ciberseguridad_multiagente.py --repeticiones 3   # promedia varias corridas
python ciberseguridad_multiagente.py --simulado         # prueba el flujo sin Ollama
```

Se generan `informe_comparacion.md` y `resultados_evaluacion.json`. Los supuestos de costo (potencia del equipo, tarifa de energía y TRM) se ajustan en el diccionario `CONFIG` del script.

## Estructura

```
├── reto_multiagente_ciberseguridad.ipynb   # cuaderno para Colab
├── ciberseguridad_multiagente.py           # prototipo completo
└── resultados/
    └── informe_comparacion.md              # resultados de la ejecución
```

## Tecnologías

Python · Ollama · Qwen 2.5 (3B) · RAG (TF-IDF) · Tool calling · LLM como juez · Google Colab

## Autor

**Nicolás Góngora Rincón** · Estudiante de Ingeniería de Sistemas, Universidad Icesi

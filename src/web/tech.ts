// Technologies of a site, each with its evidence. Two sources: rules (below, written for this tool) and generic
// readers that need no list — version in a CDN address, licence banner of a library, packages named by a source map.
import { cutText } from '../util/cut.ts';

/**
 * One line per technology: name ¦ category ¦ signals… → what it implies. Signals:
 *   gen R (generator), meta N=R, head N[=R] (response header), cook R (cookie name), url R (address of a script, style,
 *   image, link…), html R (source of the page), js T (text present in a script), jsv R (version, read in the scripts
 *   once recognized), tag N (custom element), dns T=R (public record), conn R (host contacted by the code).
 * A capture group gives the version.
 */
const RULES = String.raw`
WordPress ¦ CMS ¦ gen ^WordPress ?([\d.]*) ¦ url /wp-(?:content|includes)/ ¦ head link=api\.w\.org ¦ cook ^wordpress_|^wp-settings → PHP, MySQL
WooCommerce ¦ E-commerce ¦ gen ^WooCommerce ?([\d.]*) ¦ url /plugins/woocommerce/ ¦ cook ^woocommerce_ → WordPress
Elementor ¦ Page builder ¦ gen ^Elementor ?([\d.]*) ¦ url /plugins/elementor(?:-pro)?/ → WordPress
Divi ¦ Page builder ¦ url /themes/Divi/ ¦ html et_pb_section → WordPress
WPBakery ¦ Page builder ¦ gen Visual Composer ¦ url /plugins/js_composer/ → WordPress
Gutenberg blocks ¦ Page builder ¦ html class="[^"]*\bwp-block- → WordPress
Yoast SEO ¦ SEO ¦ html <!-- This site is optimized with the Yoast SEO (?:Premium )?plugin v([\d.]+) → WordPress
Rank Math ¦ SEO ¦ html Rank Math|rank-math-schema → WordPress
All in One SEO ¦ SEO ¦ html All in One SEO (?:Pro )?([\d.]+) ¦ gen All in One SEO → WordPress
Jetpack ¦ Plugin ¦ url /plugins/jetpack/|(?:stats|c0|i[0-3])\.wp\.com → WordPress
Contact Form 7 ¦ Plugin ¦ url /plugins/contact-form-7/.*?(?:ver=([\d.]+))? → WordPress
WP Rocket ¦ Cache ¦ html This website is like a Rocket|wp-rocket ¦ url /cache/min/ → WordPress
LiteSpeed Cache ¦ Cache ¦ head x-litespeed-cache ¦ html Page (?:cached|generated) by LiteSpeed Cache ([\d.]*)
W3 Total Cache ¦ Cache ¦ html Performance optimized by W3 Total Cache → WordPress
Drupal ¦ CMS ¦ gen ^Drupal ?(\d*) ¦ head x-drupal-cache ¦ head x-generator=^Drupal ?(\d*) ¦ head x-drupal-dynamic-cache ¦ html data-drupal-|Drupal\.settings ¦ url /sites/(?:default|all)/(?:files|themes|modules)/ → PHP
Joomla ¦ CMS ¦ gen ^Joomla ¦ url /media/(?:jui|system/js|vendor/joomla)|/components/com_ → PHP
TYPO3 ¦ CMS ¦ gen ^TYPO3 ?(?:CMS)? ?([\d.]*) ¦ url /typo3(?:conf|temp)/ → PHP
Contao ¦ CMS ¦ gen ^Contao → PHP
SPIP ¦ CMS ¦ gen ^SPIP ?([\d.]*) ¦ head composed-by=SPIP ?([\d.]*) → PHP
Concrete CMS ¦ CMS ¦ gen ^concrete5?(?: CMS)?[ -]*([\d.]*) ¦ html CCM_CID → PHP
Craft CMS ¦ CMS ¦ cook ^CraftSessionId ¦ head x-powered-by=Craft CMS → PHP
ExpressionEngine ¦ CMS ¦ cook ^exp_(?:last_activity|tracker|csrf) → PHP
October CMS ¦ CMS ¦ cook ^october_session ¦ gen OctoberCMS → Laravel
Statamic ¦ CMS ¦ head x-powered-by=Statamic → Laravel
Kirby ¦ CMS ¦ head x-powered-by=Kirby → PHP
MODX ¦ CMS ¦ head x-powered-by=MODX → PHP
PrestaShop ¦ E-commerce ¦ gen ^PrestaShop ¦ cook ^PrestaShop- ¦ html var prestashop ?= ¦ head powered-by=PrestaShop → PHP
Magento ¦ E-commerce ¦ html data-mage-init|Magento_|mage/cookies ¦ url /static/(?:version\d+/)?frontend/[^/\s]+/[^/\s]+/[a-z]{2}_[a-z]{2}/|/skin/frontend/ ¦ cook ^mage- ¦ head x-magento-cache-debug → PHP, MySQL
OpenCart ¦ E-commerce ¦ cook ^OCSESSID ¦ url /catalog/view/(?:theme|javascript)/ → PHP
Shopware ¦ E-commerce ¦ head sw-version-id ¦ html data-plugin-offcanvas ¦ gen ^Shopware → PHP
Shopify ¦ E-commerce ¦ url cdn\.shopify\.com|/cdn/shop/ ¦ head x-shopid ¦ head x-shopify-stage ¦ html Shopify\.theme ¦ cook ^_shopify_ ¦ head powered-by=Shopify
Shopify Hydrogen ¦ Framework ¦ js @shopify/hydrogen ¦ head powered-by=Hydrogen → React, Shopify
BigCommerce ¦ E-commerce ¦ url cdn\d*\.bigcommerce\.com ¦ html stencil-utils
Salesforce Commerce Cloud ¦ E-commerce ¦ url /on/demandware\.(?:static|store)/ ¦ cook ^dwsid|^dwanonymous_
SAP Commerce (Hybris) ¦ E-commerce ¦ url /_ui/(?:responsive|desktop)/|/medias/.*?context= → Java
Oracle Commerce ¦ E-commerce ¦ head x-atg-version ¦ url /file/general/|occs-static → Java
Ecwid ¦ E-commerce ¦ url app\.ecwid\.com
Snipcart ¦ E-commerce ¦ url cdn\.snipcart\.com
Medusa ¦ E-commerce ¦ js @medusajs/
Saleor ¦ E-commerce ¦ conn \.saleor\.cloud ¦ js saleorApp
commercetools ¦ E-commerce ¦ conn commercetools\.com
VTEX ¦ E-commerce ¦ url vteximg\.com|vtexassets\.com ¦ cook ^VtexRCSessionIdv7|^vtex_
Tiendanube ¦ E-commerce ¦ url (?:dcdn|d2r9epyceweg5n).*?tiendanube
Wix ¦ Site builder ¦ gen ^Wix\.com ¦ url static\.(?:wixstatic|parastorage)\.com ¦ head x-wix-request-id
Squarespace ¦ Site builder ¦ gen ^Squarespace ¦ url (?:static1|assets)\.squarespace\.com ¦ head server=^Squarespace
Webflow ¦ Site builder ¦ gen ^Webflow ¦ html data-wf-(?:page|site)= ¦ url (?:assets|uploads-ssl|cdn\.prod)\.website-files\.com
Framer ¦ Site builder ¦ gen ^Framer ?(\S*) ¦ url framerusercontent\.com → React
Bubble ¦ Site builder ¦ head x-bubble-capacity-used ¦ html bubble_bundle_name|_bubble_page_load_data
Weebly ¦ Site builder ¦ url cdn\d*\.editmysite\.com
Jimdo ¦ Site builder ¦ gen ^Jimdo ¦ url (?:assets|fonts|u)\.jimstatic\.com
Duda ¦ Site builder ¦ url (?:irp|static|lirp)\.(?:cdn-website|multiscreensite)\.com
Tilda ¦ Site builder ¦ url static\.tildacdn\.(?:com|net) ¦ html <!--\s*Tilda
GoDaddy Website Builder ¦ Site builder ¦ gen Starfield Technologies|Go Daddy ¦ url img1\.wsimg\.com
Carrd ¦ Site builder ¦ html Made with Carrd
Readymag ¦ Site builder ¦ url readymag\.com
Canva Sites ¦ Site builder ¦ html canva-website|_app_canva
HubSpot CMS ¦ CMS ¦ gen ^HubSpot ¦ url (?:js|cdn2)\.(?:hs-scripts|hubspot)\.(?:com|net) ¦ head x-hs-hub-id
Ghost ¦ CMS ¦ gen ^Ghost ?([\d.]*) ¦ head x-ghost-cache-status → Node.js
Strapi ¦ CMS ¦ head x-powered-by=Strapi → Node.js
Contentful ¦ Headless CMS ¦ url (?:images|assets|cdn)\.ctfassets\.net ¦ conn (?:cdn|graphql)\.contentful\.com
Sanity ¦ Headless CMS ¦ url cdn\.sanity\.io ¦ conn apicdn\.sanity\.io
Storyblok ¦ Headless CMS ¦ url a(?:-\w\w)?\.storyblok\.com
Prismic ¦ Headless CMS ¦ url \.(?:cdn\.)?prismic\.io ¦ conn \.prismic\.io
DatoCMS ¦ Headless CMS ¦ url www\.datocms-assets\.com
Directus ¦ Headless CMS ¦ head x-powered-by=Directus
Builder.io ¦ Headless CMS ¦ url cdn\.builder\.io
Adobe Experience Manager ¦ CMS ¦ url /etc(?:\.clientlibs|/designs)/|/content/dam/ ¦ html data-cmp-|cq:Page → Java
Sitecore ¦ CMS ¦ cook ^SC_ANALYTICS_GLOBAL_COOKIE|#lang$ ¦ url /-/(?:media|jssmedia)/ → ASP.NET
Umbraco ¦ CMS ¦ head x-umbraco-version ¦ url /umbraco/ → ASP.NET
Kentico ¦ CMS ¦ gen ^Kentico ¦ cook ^CMSPreferredCulture ¦ url /CMSPages/GetResource → ASP.NET
SharePoint ¦ CMS ¦ head microsoftsharepointteamservices=([\d.]+) ¦ head sprequestguid ¦ gen ^Microsoft SharePoint → ASP.NET
DNN ¦ CMS ¦ cook ^\.?DOTNETNUKE|^dnn_ ¦ gen DotNetNuke → ASP.NET
Liferay ¦ CMS ¦ head liferay-portal=(.+) ¦ cook ^GUEST_LANGUAGE_ID ¦ html Liferay\. → Java
Bitrix ¦ CMS ¦ head x-powered-cms=Bitrix ¦ url /bitrix/(?:js|cache|templates)/ ¦ cook ^BITRIX_ → PHP
Plone ¦ CMS ¦ gen ^Plone → Python
Wagtail ¦ CMS ¦ html wagtailuserbar|/static/wagtail → Django
Django ¦ Framework ¦ cook ^django_(?:session|language)|^csrftoken ¦ html csrfmiddlewaretoken ¦ url /static/admin/ → Python
Flask ¦ Framework ¦ head server=Werkzeug/([\d.]+) → Python
FastAPI ¦ Framework ¦ html FastAPI - Swagger UI|fastapi\.tiangolo → Python
Streamlit ¦ Framework ¦ html You need to enable JavaScript to run this app\.[\s\S]*streamlit|<title>Streamlit ¦ url /static/js/.*streamlit → Python
Gradio ¦ Framework ¦ html window\.gradio_config|gradio-app ¦ tag gradio-app → Python
Ruby on Rails ¦ Framework ¦ meta csrf-param=authenticity_token ¦ url /assets/application-[0-9a-f]{32,64}\.(?:js|css)|/rails/active_storage/ ¦ head x-powered-by=Phusion Passenger ¦ head x-runtime → Ruby
Hotwire Turbo ¦ Library ¦ tag turbo-frame ¦ tag turbo-cable-stream-source ¦ js @hotwired/turbo
Stimulus ¦ Library ¦ html data-controller="[\w-]+ ¦ js @hotwired/stimulus
Laravel ¦ Framework ¦ cook ^laravel_session|^XSRF-TOKEN$ ¦ html window\.Laravel → PHP
Livewire ¦ Framework ¦ html wire:(?:id|snapshot|initial-data)= ¦ url /livewire/livewire(?:\.min)?\.js → Laravel
Inertia.js ¦ Framework ¦ html data-page="\{&quot;component|id="app" data-page= ¦ head x-inertia
Symfony ¦ Framework ¦ head x-debug-token ¦ cook ^sf_redirect ¦ url ^https?://[^/\n]+/bundles/(?:framework|app|fosjsrouting|sonata|easyadmin|nelmio|[a-z]+bundle)\w*/ → PHP
CodeIgniter ¦ Framework ¦ cook ^ci_session|^ci_csrf_token → PHP
Yii ¦ Framework ¦ cook ^YII_CSRF_TOKEN|^_csrf-(?:frontend|backend) ¦ url /assets/[0-9a-f]{8}/(?:js/)?yii → PHP
CakePHP ¦ Framework ¦ cook ^cakephp|^CAKEPHP → PHP
Nette ¦ Framework ¦ head x-powered-by=Nette ¦ cook ^nette-browser|^_nss → PHP
PHP ¦ Language ¦ head x-powered-by=PHP/?([\d.]*) ¦ cook ^PHPSESSID$ ¦ url \.php(?:[?#]|$)
ASP.NET ¦ Framework ¦ head x-aspnet-version=(.+) ¦ head x-powered-by=ASP\.NET ¦ cook ^ASP\.NET_SessionId|^\.ASPXAUTH ¦ html __VIEWSTATE ¦ url \.aspx
ASP.NET Core ¦ Framework ¦ cook ^\.AspNetCore\. ¦ head server=^Kestrel → .NET
ASP.NET MVC ¦ Framework ¦ head x-aspnetmvc-version=(.+) ¦ cook ^__RequestVerificationToken → ASP.NET
Blazor WebAssembly ¦ Framework ¦ url _framework/blazor\.webassembly(?:\.[\w]+)?\.js ¦ js blazor.webassembly → .NET, WebAssembly
Blazor Server ¦ Framework ¦ url _framework/blazor\.(?:server|web)(?:\.\w+)?\.js → .NET
Java Servlet / JSP ¦ Framework ¦ cook ^JSESSIONID$ ¦ head x-powered-by=Servlet|JSP ¦ url \.jsp(?:[?#;]|$) → Java
Spring ¦ Framework ¦ head x-application-context ¦ html Whitelabel Error Page → Java
JavaServer Faces ¦ Framework ¦ html javax\.faces\.|jakarta\.faces\. ¦ url javax\.faces\.resource → Java
Vaadin ¦ Framework ¦ url /VAADIN/ ¦ tag vaadin-app-layout ¦ js Vaadin.Flow → Java
Google Web Toolkit ¦ Framework ¦ url \.nocache\.js ¦ meta gwt:property=. → Java
Grails ¦ Framework ¦ head x-grails → Java
Play Framework ¦ Framework ¦ cook ^PLAY_SESSION$ → Java
Phoenix ¦ Framework ¦ html phx-(?:click|socket|main)|data-phx- ¦ js phoenix_live_view → Elixir
Phoenix LiveView ¦ Framework ¦ html data-phx-(?:main|session) → Phoenix
Express ¦ Server ¦ head x-powered-by=^Express → Node.js
Koa ¦ Server ¦ head x-powered-by=^koa → Node.js
NestJS ¦ Framework ¦ head x-powered-by=NestJS → Node.js
AdonisJS ¦ Framework ¦ cook ^adonis-session → Node.js
Sails.js ¦ Framework ¦ cook ^sails\.sid → Node.js
Meteor ¦ Framework ¦ html __meteor_runtime_config__ ¦ js Meteor.startup → Node.js
Next.js ¦ Framework ¦ url /_next/static/ ¦ html id="__NEXT_DATA__"|self\.__next_f ¦ head x-powered-by=^Next\.js ?([\d.]*) ¦ head x-nextjs-cache ¦ jsv (?:window\.next=\{version:|version:)"(\d{2}\.\d+\.\d+)" → React, Node.js
Nuxt ¦ Framework ¦ url /_nuxt/ ¦ html window\.__NUXT__|id="__nuxt"|__NUXT_DATA__ ¦ head x-powered-by=^Nuxt → Vue.js, Node.js
Gatsby ¦ Framework ¦ gen ^Gatsby ?([\d.]*) ¦ html id="___gatsby" ¦ url /page-data/app-data\.json → React
Remix ¦ Framework ¦ html window\.__remixContext|__remixManifest ¦ js __remixManifest → React
React Router (framework) ¦ Framework ¦ html __reactRouterContext|__reactRouterManifest ¦ js __reactRouterVersion ¦ jsv __reactRouterVersion\s*=\s*"([\d.]+) → React
TanStack Start ¦ Framework ¦ html __TSR_|tsr-once → React
Astro ¦ Framework ¦ gen ^Astro v?([\d.]*) ¦ tag astro-island ¦ url /_astro/
SvelteKit ¦ Framework ¦ html __sveltekit_|data-sveltekit- ¦ url /_app/immutable/ → Svelte
Qwik ¦ Framework ¦ html q:container= ¦ jsv q:version="([\d.]+)
SolidStart ¦ Framework ¦ html data-hk=.*_\$HY → SolidJS
Fresh ¦ Framework ¦ html __FRSH_|_frsh/ → Deno, Preact
Docusaurus ¦ Static site generator ¦ gen ^Docusaurus v?([\d.]*) ¦ html id="__docusaurus" → React
VitePress ¦ Static site generator ¦ gen ^VitePress v?([\d.]*) ¦ html id="VPContent"|__VP_HASH_MAP__ → Vue.js
VuePress ¦ Static site generator ¦ gen ^VuePress ?([\d.]*) → Vue.js
Hugo ¦ Static site generator ¦ gen ^Hugo ?([\d.]*)
Jekyll ¦ Static site generator ¦ gen ^Jekyll v?([\d.]*) ¦ html Begin Jekyll SEO tag v([\d.]+)
Hexo ¦ Static site generator ¦ gen ^Hexo ?([\d.]*)
Eleventy ¦ Static site generator ¦ gen ^Eleventy v?([\d.]*)
Pelican ¦ Static site generator ¦ gen ^Pelican
Zola ¦ Static site generator ¦ gen ^Zola
MkDocs ¦ Static site generator ¦ gen ^mkdocs-([\d.]+) ¦ html Documentation built with MkDocs
Material for MkDocs ¦ Theme ¦ gen mkdocs-material-([\d.]+) ¦ html data-md-color-scheme → MkDocs
Sphinx ¦ Static site generator ¦ html Created using <a href="https?://(?:www\.)?sphinx|searchindex\.js|DOCUMENTATION_OPTIONS ¦ jsv Sphinx</a> ([\d.]+)
Read the Docs ¦ Hosting ¦ head x-rtd-project ¦ url assets\.readthedocs\.org
GitBook ¦ Static site generator ¦ gen ^GitBook ?([\d.]*) ¦ url (?:static|assets)\.gitbook\.(?:com|io)
mdBook ¦ Static site generator ¦ html <!-- Book generated using mdBook
Doxygen ¦ Static site generator ¦ gen ^Doxygen ([\d.]+)
Javadoc ¦ Static site generator ¦ gen ^javadoc/(\S+) ¦ html Generated by javadoc \(([\w.]+)\)
rustdoc ¦ Static site generator ¦ gen ^rustdoc
Gridsome ¦ Static site generator ¦ gen ^Gridsome v?([\d.]*) → Vue.js
Nextra ¦ Static site generator ¦ html nextra- → Next.js
Mintlify ¦ Static site generator ¦ gen ^Mintlify ¦ url mintlify\.(?:app|b-cdn)
Starlight ¦ Static site generator ¦ gen ^Starlight v?([\d.]*) → Astro
Redoc ¦ API documentation ¦ tag redoc ¦ url redoc(?:\.standalone)?\.js
Swagger UI ¦ API documentation ¦ url swagger-ui(?:-bundle)?\.(?:js|css) ¦ html id="swagger-ui"
React ¦ Library ¦ js react-dom ¦ js __SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED ¦ js react.element ¦ js react.transitional.element ¦ html data-reactroot|data-reactid ¦ jsv (?:react-dom(?:\.production)?(?:\.min)?\.js[\s\S]{0,80}?|reconcilerVersion:"|rendererPackageName:"react-dom"[\s\S]{0,40}?version:")v?(\d+\.\d+\.\d+)
React Native Web ¦ Library ¦ html id="react-native-stylesheet" ¦ js react-native-web → React
Expo ¦ Framework ¦ html expo-generated|_expo/static/ ¦ url /_expo/static/ → React Native Web
Preact ¦ Library ¦ js __preactattr_ ¦ js preactjs.com ¦ js __PREACT_DEVTOOLS__
Vue.js ¦ Library ¦ js __VUE_DEVTOOLS_GLOBAL_HOOK__ ¦ js __vue_app__ ¦ html data-v-[0-9a-f]{8}|data-v-app ¦ jsv Vue\.js v(\d+\.\d+\.\d+)|@vue/(?:runtime-dom|shared) v(\d+\.\d+\.\d+)|__VUE__[\s\S]{0,4000}?version\s*=\s*"(3\.\d+\.\d+)"
Vue Router ¦ Library ¦ js vue-router ¦ js router-link-exact-active ¦ jsv vue-router v(\d+\.\d+\.\d+) → Vue.js
Vuex ¦ Library ¦ js vuex ¦ jsv vuex v(\d+\.\d+\.\d+) → Vue.js
Pinia ¦ Library ¦ js patch object ¦ js piniaPlugin ¦ jsv pinia v(\d+\.\d+\.\d+) → Vue.js
Vuetify ¦ UI library ¦ html class="v-app|v-application ¦ url vuetify → Vue.js
Quasar ¦ UI library ¦ html id="q-app" ¦ url quasar → Vue.js
Element Plus ¦ UI library ¦ html class="el-(?:button|container|menu) → Vue.js
Angular ¦ Framework ¦ html ng-version="([\d.]+)" ¦ js ɵcmp ¦ js @angular/core ¦ tag app-root
AngularJS ¦ Framework ¦ html <[a-z][^<>]*\s(?:data-)?ng-(?:app|controller|repeat|bind|model)(?:=|\s|>) ¦ jsv AngularJS v(\d+\.\d+\.\d+)|full:"(1\.\d+\.\d+)" ¦ url angular(?:js)?/(1\.[\d.]+)/
Svelte ¦ Library ¦ html class="[^"]*\bsvelte-[a-z0-9]{6,} ¦ js __svelte
SolidJS ¦ Library ¦ html _\$HY ¦ js solid-proxy ¦ js solid-track ¦ js _$HY
Alpine.js ¦ Library ¦ html \bx-(?:data|init|show)= ¦ js alpine:init ¦ url alpinejs(?:@([\d.]+))?
htmx ¦ Library ¦ html \bhx-(?:get|post|trigger|swap|target)= ¦ js htmx.org ¦ url htmx(?:\.org)?(?:@([\d.]+))?
Lit ¦ Library ¦ js litHtmlVersions ¦ js lit-element ¦ jsv litHtmlVersions\W{1,40}?\.push\("([\d.]+)
Stencil ¦ Library ¦ html data-stencil-build|s-id="\d ¦ js __stencil
Polymer ¦ Library ¦ js Polymer.Element ¦ tag dom-module
Ember.js ¦ Framework ¦ meta [\w-]+/config/environment=. ¦ html class="ember-(?:application|view) ¦ jsv Ember\.VERSION\s*=\s*"([\d.]+)
Backbone.js ¦ Library ¦ js Backbone.Model ¦ jsv Backbone\.VERSION\s*=\s*["']([\d.]+)
Knockout ¦ Library ¦ html data-bind=" ¦ js ko.observable
Mithril ¦ Library ¦ js mithril.js
Marko ¦ Library ¦ html <!--M[#_]|data-marko
Elm ¦ Language ¦ js _Platform_worker ¦ js Elm.Main ¦ js $elm$core$
PureScript ¦ Language ¦ js PureScript ¦ js Control_Monad
ReScript ¦ Language ¦ js RescriptReactRouter ¦ js Caml_option
ClojureScript ¦ Language ¦ js cljs.core ¦ js cljs$core ¦ js cljs$lang
Scala.js ¦ Language ¦ js $c_jl_Object ¦ js scala.scalajs
Kotlin/JS ¦ Language ¦ js kotlin_kotlin ¦ js kotlin.kotlin
Dart ¦ Language ¦ js dart2js ¦ js dartNativeDispatchHooksTransformer ¦ js _dart_
Flutter Web ¦ Framework ¦ url flutter(?:_bootstrap|_service_worker)?\.js|canvaskit ¦ js _flutter ¦ tag flt-glass-pane ¦ html flutter-view → Dart
CoffeeScript ¦ Language ¦ jsv Generated by CoffeeScript ([\d.]+) ¦ js Generated by CoffeeScript
TypeScript helpers ¦ Language ¦ js __awaiter ¦ js __extends
Emscripten ¦ WebAssembly ¦ js asm._emscripten ¦ js wasmBinaryFile ¦ js _emscripten_ → WebAssembly
wasm-bindgen (Rust) ¦ WebAssembly ¦ js __wbindgen_ ¦ js __wbg_ → WebAssembly
TinyGo / Go ¦ WebAssembly ¦ js wasm_exec ¦ js runtime.wasmExit → WebAssembly
Pyodide ¦ WebAssembly ¦ url pyodide ¦ js loadPyodide → WebAssembly, Python
PyScript ¦ WebAssembly ¦ url pyscript\.net ¦ tag py-script → Pyodide
Unity WebGL ¦ Game engine ¦ html createUnityInstance|unityInstance|UnityLoader ¦ url \.(?:framework|loader)\.js(?:\.gz|\.br|\.unityweb)?$ ¦ js unityFramework → WebAssembly
Godot (web export) ¦ Game engine ¦ html GODOT_CONFIG|godot\.js ¦ js Godot Engine → WebAssembly
Phaser ¦ Game engine ¦ js Phaser.Game ¦ jsv Phaser v(\d+\.\d+\.\d+)
PixiJS ¦ Graphics ¦ js __PIXI_ ¦ js PixiJS ¦ jsv (?:pixi\.js - v|PixiJS )(\d+\.\d+\.\d+)
Babylon.js ¦ Graphics ¦ js babylonjs ¦ js BABYLON. ¦ jsv Babylon\.js v(\d+\.\d+\.\d+)
Three.js ¦ Graphics ¦ js WebGLRenderer ¦ js __THREE__ ¦ jsv (?:REVISION\s*=\s*"|__THREE__="|revision:")(\d{2,3})
PlayCanvas ¦ Game engine ¦ js PlayCanvas Engine ¦ js playcanvas.com ¦ jsv PlayCanvas Engine v([\d.]+)
Cocos Creator ¦ Game engine ¦ js cocos-js ¦ url cocos(?:2d)?-js|cc\.js
Construct ¦ Game engine ¦ url c3runtime|c2runtime
Spline ¦ Graphics ¦ tag spline-viewer ¦ url prod\.spline\.design
Lottie ¦ Graphics ¦ js lottie-web ¦ tag lottie-player ¦ tag dotlottie-player ¦ js bodymovin
Rive ¦ Graphics ¦ js @rive-app ¦ url rive\.wasm
D3 ¦ Graphics ¦ js d3js.org ¦ jsv https://d3js\.org v?(\d+\.\d+\.\d+) ¦ url /d3(?:\.v(\d+))?(?:\.min)?\.js
Chart.js ¦ Graphics ¦ js chartjs.org ¦ jsv Chart\.js v?(\d+\.\d+\.\d+)
ECharts ¦ Graphics ¦ js [ECharts] ¦ js zrender ¦ js echarts.init ¦ url echarts(?:\.min)?\.js
Highcharts ¦ Graphics ¦ js Highcharts ¦ jsv Highcharts JS v(\d+\.\d+\.\d+)
Plotly ¦ Graphics ¦ js js-plotly-plot ¦ jsv plotly\.js (?:\(.*?\) )?v(\d+\.\d+\.\d+)
ApexCharts ¦ Graphics ¦ js apexcharts-canvas ¦ jsv ApexCharts v(\d+\.\d+\.\d+)
amCharts ¦ Graphics ¦ js amcharts.com ¦ url amcharts\.com/lib
Mermaid ¦ Graphics ¦ js mermaidAPI ¦ js __esbuild_esm_mermaid ¦ html class="mermaid"
jQuery ¦ Library ¦ js jQuery.fn ¦ js jquery.org/license ¦ url /jquery(?:[-.](\d+\.\d+\.\d+))?(?:\.slim)?(?:\.min)?\.js ¦ jsv jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)
jQuery UI ¦ UI library ¦ url jquery-ui(?:[-.](\d+\.\d+\.\d+))? ¦ jsv jQuery UI - v(\d+\.\d+\.\d+) → jQuery
jQuery Migrate ¦ Library ¦ url jquery-migrate ¦ jsv jQuery Migrate - v(\d+\.\d+\.\d+) → jQuery
Underscore ¦ Library ¦ jsv Underscore\.js (\d+\.\d+\.\d+) ¦ js Underscore.js
Lodash ¦ Library ¦ js lodash.templateSources ¦ url /lodash(?:\.core)?(?:\.min)?\.js ¦ js __lodash_hash_undefined__ ¦ jsv \.VERSION\s*=\s*"(4\.\d+\.\d+)"
Moment.js ¦ Library ¦ js momentjs.com ¦ js Moment Timezone ¦ jsv //! version : (\d+\.\d+\.\d+)
Day.js ¦ Library ¦ js $isDayjsObject
Luxon ¦ Library ¦ js Invalid Luxon
Axios ¦ Library ¦ js isAxiosError ¦ js AxiosError ¦ jsv Axios v(\d+\.\d+\.\d+)
RxJS ¦ Library ¦ js Symbol.observable ¦ js OperatorSubscriber
Redux ¦ Library ¦ js @@redux/INIT ¦ js __REDUX_DEVTOOLS_EXTENSION__
Zustand ¦ Library ¦ js [zustand
MobX ¦ Library ¦ js __mobxInstanceCount ¦ js __mobxGlobals
XState ¦ Library ¦ js xstate.init ¦ js xstate.done
TanStack Query ¦ Library ¦ js QueryClientProvider ¦ js tanstack.com/query
SWR ¦ Library ¦ js $swr$
Apollo Client ¦ GraphQL ¦ js __APOLLO_CLIENT__ ¦ js ApolloClient ¦ html __APOLLO_STATE__ → GraphQL
Relay ¦ GraphQL ¦ js relay-runtime ¦ js RelayModernRecord → GraphQL
urql ¦ GraphQL ¦ js @urql/ ¦ js urql-client → GraphQL
GraphQL ¦ API ¦ js OperationDefinition ¦ js __typename
tRPC ¦ API ¦ js TRPCClientError
gRPC-web ¦ API ¦ js grpc-web ¦ js application/grpc-web
Socket.IO ¦ API ¦ js /socket.io ¦ url /socket\.io/ ¦ jsv Socket\.IO v(\d+\.\d+\.\d+)
SignalR ¦ API ¦ js $.signalR ¦ js jQuery.signalR ¦ url /signalr/(?:hubs|negotiate) ¦ js HubConnectionBuilder → .NET
Framer Motion ¦ Library ¦ js framer-motion ¦ js data-framer-appear-id
GSAP ¦ Library ¦ js GreenSock ¦ js gsap.config ¦ jsv (?:GSAP|gsap) (\d+\.\d+\.\d+)
Anime.js ¦ Library ¦ jsv anime(?:\.js|js) (?:- )?v(\d+\.\d+\.\d+) ¦ js animejs.com
Swiper ¦ Library ¦ html class="[^"]*swiper-(?:container|wrapper) ¦ jsv Swiper (\d+\.\d+\.\d+)
Slick ¦ Library ¦ html class="[^"]*slick-(?:slider|initialized) ¦ url slick(?:\.min)?\.js
Workbox ¦ Library ¦ js workbox: ¦ js workbox-precache ¦ jsv workbox:core:(\d+\.\d+\.\d+)
Partytown ¦ Library ¦ url ~partytown ¦ html data-partytown
Turbolinks ¦ Library ¦ html data-turbolinks ¦ js Turbolinks
Pjax ¦ Library ¦ html data-pjax ¦ js jquery.pjax
Zone.js ¦ Library ¦ js __zone_symbol__ → Angular
core-js ¦ Library ¦ js core-js ¦ js __core-js_shared__ ¦ jsv (?:core-js.{0,400}?version:\s*"|"versions"[\s\S]{0,80}?version:")(\d+\.\d+\.\d+)
Modernizr ¦ Library ¦ js Modernizr ¦ jsv modernizr (\d+\.\d+\.\d+)
Monaco Editor ¦ Editor ¦ js monaco-editor ¦ url monaco-editor
CodeMirror ¦ Editor ¦ js CodeMirror- ¦ js cm-editor ¦ html class="[^"]*(?:CodeMirror|cm-editor)
Ace ¦ Editor ¦ url /ace(?:\.min)?\.js ¦ js ace/ace
TinyMCE ¦ Editor ¦ url tinymce ¦ js tinymce.init ¦ js tinyMCEPreInit
CKEditor ¦ Editor ¦ url ckeditor ¦ js CKEDITOR
Quill ¦ Editor ¦ js ql-editor ¦ html ql-container
ProseMirror ¦ Editor ¦ js ProseMirror
Prism ¦ Library ¦ js Prism.languages ¦ url prism(?:\.min)?\.(?:js|css)
highlight.js ¦ Library ¦ html class="hljs ¦ jsv Highlight\.js v?(\d+\.\d+\.\d+)
KaTeX ¦ Library ¦ html class="katex ¦ url katex(?:@([\d.]+))?
MathJax ¦ Library ¦ url mathjax(?:@([\d.]+)|/([\d.]+)/)? ¦ html window\.MathJax|MathJax\.Hub ¦ js MathJax.Hub
Leaflet ¦ Maps ¦ js leafletjs.com ¦ html class="leaflet- ¦ url leaflet(?:@([\d.]+))?(?:/dist)?/leaflet ¦ jsv Leaflet (\d+\.\d+\.\d+)
OpenLayers ¦ Maps ¦ js ol-viewport
Mapbox GL ¦ Maps ¦ js mapboxgl- ¦ url (?:api|api\.tiles)\.mapbox\.com → Mapbox
Mapbox ¦ Maps ¦ conn (?:api|events)\.mapbox\.com ¦ url api\.mapbox\.com
MapLibre ¦ Maps ¦ js maplibregl-
Google Maps ¦ Maps ¦ url maps\.google(?:apis)?\.com/maps|maps\.gstatic ¦ conn maps\.googleapis\.com
CesiumJS ¦ Maps ¦ js CESIUM_BASE_URL ¦ js Cesium.
Bootstrap ¦ CSS framework ¦ url bootstrap(?:[@/.-]v?(\d+\.\d+\.\d+))?(?:/[\w/]*)?(?:\.bundle)?(?:\.min)?\.(?:css|js) ¦ jsv Bootstrap v(\d+\.\d+\.\d+) ¦ html class="[^"]*\bnavbar-expand ¦ css Bootstrap v
Tailwind CSS ¦ CSS framework ¦ html class="[^"]*\b(?:(?:sm|md|lg|xl|dark|hover):[\w-]+|(?:px|py|mt|mb)-\d+(?:\.5)?\b[^"]*\b(?:flex|grid|text-(?:sm|lg|xl))) ¦ url cdn\.tailwindcss\.com ¦ css --tw- ¦ jsv tailwindcss v(\d+\.\d+\.\d+)
Bulma ¦ CSS framework ¦ url bulma(?:@([\d.]+))? ¦ css bulma.io
Foundation ¦ CSS framework ¦ url foundation(?:\.min)?\.(?:css|js) ¦ css foundation.zurb.com
Semantic UI ¦ CSS framework ¦ url semantic(?:\.min)?\.(?:css|js) ¦ css semantic-ui
UIkit ¦ CSS framework ¦ html class="[^"]*\buk-(?:container|grid|navbar) ¦ jsv UIkit (\d+\.\d+\.\d+)
Materialize ¦ CSS framework ¦ url materialize(?:\.min)?\.(?:css|js)
Material UI ¦ UI library ¦ html class="[^"]*\bMui[A-Z]\w+-root ¦ js MuiButton → React
Ant Design ¦ UI library ¦ html class="[^"]*\bant-(?:btn|layout|menu|row) ¦ js ant-btn → React
Chakra UI ¦ UI library ¦ html chakra-|--chakra- ¦ js --chakra- → React
Mantine ¦ UI library ¦ html mantine-|data-mantine- → React
Radix UI ¦ UI library ¦ html data-radix- ¦ js @radix-ui → React
shadcn/ui ¦ UI library ¦ html data-slot="(?:button|card|sidebar) → Radix UI, Tailwind CSS
Headless UI ¦ UI library ¦ html data-headlessui- ¦ js headlessui
Fluent UI ¦ UI library ¦ html class="[^"]*\bms-(?:Button|Stack|Layer) ¦ js fui-Button
styled-components ¦ Library ¦ html data-styled(?:-version="([\d.]+)")? ¦ js styled-components → React
Emotion ¦ Library ¦ html data-emotion= ¦ js @emotion → React
Ionic ¦ UI library ¦ tag ion-app ¦ tag ion-content ¦ js ionicframework
Capacitor ¦ Mobile shell ¦ js Capacitor.isNative ¦ js @capacitor/core
Cordova ¦ Mobile shell ¦ url cordova\.js ¦ js cordova.exec
Shoelace / Web Awesome ¦ UI library ¦ tag sl-button ¦ tag wa-button
Font Awesome ¦ Fonts ¦ url font-?awesome|kit\.fontawesome\.com|use\.fontawesome\.com ¦ html class="(?:fa[srlbd]?|fa-(?:solid|brands|regular)) fa- ¦ css Font Awesome ¦ jsv Font Awesome (?:Free|Pro) (\d+\.\d+\.\d+)
Google Fonts ¦ Fonts ¦ url fonts\.(?:googleapis|gstatic)\.com ¦ css fonts.gstatic.com
Adobe Fonts ¦ Fonts ¦ url (?:use|p)\.typekit\.net
Bunny Fonts ¦ Fonts ¦ url fonts\.bunny\.net
webpack ¦ Build tool ¦ js webpackJsonp ¦ js webpackChunk ¦ js __webpack_require__ ¦ js webpack://
Turbopack ¦ Build tool ¦ js TURBOPACK ¦ js __turbopack_
Vite ¦ Build tool ¦ js __vite__mapDeps ¦ js __vitePreload ¦ js vite:preloadError ¦ url /@vite/client
Rollup ¦ Build tool ¦ js createCommonjsModule ¦ js _mergeNamespaces
Parcel ¦ Build tool ¦ js parcelRequire
esbuild ¦ Build tool ¦ js __esbuild_esm_mermaid ¦ js __toESM
Rspack / Rsbuild ¦ Build tool ¦ js rspackChunk ¦ js rspack
Closure Compiler ¦ Build tool ¦ js $jscomp
RequireJS ¦ Build tool ¦ js requirejs.config ¦ js requirejs.org ¦ url /require(?:\.min)?\.js
SystemJS ¦ Build tool ¦ js System.register([ ¦ url system(?:\.min)?\.js
Module Federation ¦ Build tool ¦ url remoteEntry\.js ¦ js __federation_
single-spa ¦ Framework ¦ js single-spa
Babel (in the browser) ¦ Build tool ¦ url babel(?:-standalone)?(?:\.min)?\.js ¦ html type="text/babel"
Nginx ¦ Server ¦ head server=^nginx(?:/([\d.]+))?
OpenResty ¦ Server ¦ head server=^openresty(?:/([\d.]+))? → Nginx
Apache ¦ Server ¦ head server=^Apache(?:/([\d.]+))?(?![-\w])
Microsoft IIS ¦ Server ¦ head server=^Microsoft-IIS(?:/([\d.]+))?
LiteSpeed ¦ Server ¦ head server=^LiteSpeed
Caddy ¦ Server ¦ head server=^Caddy ¦ head via=Caddy
Tengine ¦ Server ¦ head server=^Tengine(?:/([\d.]+))?
Apache Tomcat ¦ Server ¦ head server=^Apache-Coyote|Tomcat ¦ html <title>[^<]{0,80}Apache Tomcat/([\d.]+) → Java
Jetty ¦ Server ¦ head server=^Jetty(?:\(([\w.]+))? → Java
WildFly / JBoss ¦ Server ¦ head server=WildFly|JBoss ¦ head x-powered-by=JBoss|Undertow → Java
WebLogic ¦ Server ¦ head x-oracle-dms-ecid ¦ html <title>[^<]{0,80}WebLogic → Java
WebSphere ¦ Server ¦ head server=WebSphere ¦ cook ^WASReqURL → Java
Gunicorn ¦ Server ¦ head server=^gunicorn(?:/([\d.]+))? → Python
Uvicorn ¦ Server ¦ head server=^uvicorn → Python
Waitress ¦ Server ¦ head server=^waitress → Python
Tornado ¦ Server ¦ head server=^TornadoServer/([\d.]+) → Python
Puma ¦ Server ¦ head server=^puma ([\d.]+)? → Ruby
Phusion Passenger ¦ Server ¦ head server=Phusion Passenger(?: \(R\))? ?([\d.]*) ¦ head x-powered-by=Phusion Passenger
Cowboy ¦ Server ¦ head server=^Cowboy → Erlang
Envoy ¦ Proxy ¦ head server=^envoy ¦ head x-envoy-upstream-service-time
Istio ¦ Proxy ¦ head server=^istio-envoy → Envoy
Traefik ¦ Proxy ¦ html <title>Traefik
HAProxy ¦ Proxy ¦ html No server is available to handle this request
Varnish ¦ Cache ¦ head x-varnish ¦ head via=varnish
Squid ¦ Cache ¦ head server=^squid(?:/([\d.]+))? ¦ head via=squid
Kong ¦ API gateway ¦ head via=kong(?:/([\d.]+))? ¦ head x-kong-upstream-latency
Deno ¦ Runtime ¦ head server=^deno|Deno Deploy
Bun ¦ Runtime ¦ head server=^Bun
Cloudflare ¦ CDN ¦ head cf-ray ¦ head server=^cloudflare ¦ cook ^__cf_bm$|^cf_clearance$
Cloudflare DNS ¦ DNS ¦ dns NS=ns\.cloudflare\.com
Amazon Route 53 ¦ DNS ¦ dns NS=awsdns-
Azure DNS ¦ DNS ¦ dns NS=azure-dns\.
Google Cloud DNS ¦ DNS ¦ dns NS=ns-cloud-|googledomains\.com
NS1 ¦ DNS ¦ dns NS=\.nsone\.net
Vercel DNS ¦ DNS ¦ dns NS=vercel-dns\.com
Akamai Edge DNS ¦ DNS ¦ dns NS=\.akam\.net
UltraDNS ¦ DNS ¦ dns NS=ultradns\.
DNSimple ¦ DNS ¦ dns NS=dnsimple
DNS Made Easy ¦ DNS ¦ dns NS=dnsmadeeasy
GoDaddy DNS ¦ DNS ¦ dns NS=domaincontrol\.com
Namecheap DNS ¦ DNS ¦ dns NS=registrar-servers\.com
Gandi DNS ¦ DNS ¦ dns NS=gandi\.net
OVH DNS ¦ DNS ¦ dns NS=ovh\.net|anycast\.me
IONOS DNS ¦ DNS ¦ dns NS=ui-dns\.
Hetzner DNS ¦ DNS ¦ dns NS=hetzner\.|first-ns\.de|second-ns\.
DigitalOcean DNS ¦ DNS ¦ dns NS=ns\d\.digitalocean\.com
Infomaniak DNS ¦ DNS ¦ dns NS=infomaniak
Wix DNS ¦ DNS ¦ dns NS=wixdns\.net
Squarespace DNS ¦ DNS ¦ dns NS=squarespacedns\.com
Cloudflare Workers ¦ Hosting ¦ url \.workers\.dev ¦ head cf-worker → Cloudflare
Cloudflare Pages ¦ Hosting ¦ url \.pages\.dev → Cloudflare
Cloudflare Web Analytics ¦ Analytics ¦ url static\.cloudflareinsights\.com
Cloudflare Rocket Loader ¦ Performance ¦ url rocket-loader\.min\.js → Cloudflare
Cloudflare Turnstile ¦ CAPTCHA ¦ url challenges\.cloudflare\.com/turnstile ¦ html class="cf-turnstile
Amazon CloudFront ¦ CDN ¦ head x-amz-cf-id ¦ head via=CloudFront ¦ dns CNAME=cloudfront\.net
Amazon S3 ¦ Hosting ¦ head server=^AmazonS3 ¦ url s3[.-][\w-]*\.?amazonaws\.com
AWS Elastic Load Balancing ¦ Hosting ¦ head server=^awselb ¦ cook ^AWSALB(?:CORS)?$|^AWSELB$ ¦ dns CNAME=elb\.amazonaws\.com
Amazon API Gateway ¦ API gateway ¦ head x-amzn-requestid ¦ conn execute-api\.[\w-]+\.amazonaws\.com
AWS Amplify ¦ Hosting ¦ url \.amplifyapp\.com ¦ js aws-amplify
Amazon Cognito ¦ Authentication ¦ conn cognito-idp\. ¦ js cognito-idp
Amazon WAF ¦ Bot protection ¦ cook ^aws-waf-token$ ¦ head x-amzn-waf-action
Akamai ¦ CDN ¦ head server=^AkamaiGHost|^AkamaiNetStorage ¦ head x-akamai-transformed ¦ dns CNAME=(?:edgekey|edgesuite|akamai(?:edge|ized)?)\.net
Akamai Bot Manager ¦ Bot protection ¦ cook ^ak_bmsc$|^_abck$|^bm_sz$ → Akamai
Fastly ¦ CDN ¦ head x-served-by=cache- ¦ head x-fastly-request-id ¦ dns CNAME=fastly\.net
Bunny CDN ¦ CDN ¦ head server=^BunnyCDN ¦ head cdn-pullzone ¦ url \.b-cdn\.net
KeyCDN ¦ CDN ¦ head server=^keycdn ¦ url \.kxcdn\.com
CDN77 ¦ CDN ¦ head server=^CDN77 ¦ head x-77-cache
Gcore ¦ CDN ¦ url \.gcdn\.co ¦ dns CNAME=gcdn\.co
StackPath ¦ CDN ¦ head x-sp-url ¦ url \.stackpathcdn\.com
Azure Front Door ¦ CDN ¦ head x-azure-ref ¦ dns CNAME=azurefd\.net
Azure App Service ¦ Hosting ¦ cook ^ARRAffinity ¦ url \.azurewebsites\.net ¦ dns CNAME=azurewebsites\.net
Azure Static Web Apps ¦ Hosting ¦ url \.azurestaticapps\.net ¦ dns CNAME=azurestaticapps\.net
Azure Blob Storage ¦ Hosting ¦ head x-ms-blob-type ¦ url \.blob\.core\.windows\.net
Google Cloud ¦ Hosting ¦ head via=^1\.1 google ¦ head x-cloud-trace-context
Google Frontend ¦ Server ¦ head server=^(?:Google Frontend|ESF|gws|GSE|sffe)
Google Cloud Storage ¦ Hosting ¦ url storage\.googleapis\.com ¦ head x-goog-generation
Firebase Hosting ¦ Hosting ¦ url \.(?:web\.app|firebaseapp\.com) ¦ html /__/firebase/
Firebase ¦ Backend service ¦ js firebaseapp.com ¦ js @firebase/ ¦ conn (?:firestore|firebaseio|identitytoolkit)\. ¦ jsv @firebase/app[\s\S]{0,200}?"(\d+\.\d+\.\d+)"
Supabase ¦ Backend service ¦ conn \.supabase\.co ¦ js supabase-js
Appwrite ¦ Backend service ¦ js X-Appwrite- ¦ conn cloud\.appwrite\.io
Convex ¦ Backend service ¦ conn \.convex\.cloud
Vercel ¦ Hosting ¦ head server=^Vercel ¦ head x-vercel-id ¦ dns CNAME=vercel-dns\.com
Vercel Analytics ¦ Analytics ¦ url /_vercel/(?:insights|speed-insights)/ → Vercel
Netlify ¦ Hosting ¦ head server=^Netlify ¦ head x-nf-request-id ¦ dns CNAME=netlify\.(?:app|com)
GitHub Pages ¦ Hosting ¦ head server=^GitHub\.com ¦ dns CNAME=github\.io
GitLab Pages ¦ Hosting ¦ dns CNAME=gitlab\.io
Render ¦ Hosting ¦ head x-render-origin-server ¦ dns CNAME=onrender\.com
Railway ¦ Hosting ¦ head server=^railway ¦ head x-railway-request-id
Fly.io ¦ Hosting ¦ head server=^Fly/ ¦ head fly-request-id
Heroku ¦ Hosting ¦ head via=vegur ¦ dns CNAME=herokudns\.com|herokuapp\.com
DigitalOcean App Platform ¦ Hosting ¦ head x-do-app-origin ¦ dns CNAME=ondigitalocean\.app
OVHcloud ¦ Hosting ¦ head x-iplb-instance
Pantheon ¦ Hosting ¦ head x-pantheon-styx-hostname
WP Engine ¦ Hosting ¦ head x-powered-by=WP Engine ¦ head wpe-backend → WordPress
Kinsta ¦ Hosting ¦ head x-kinsta-cache → WordPress
Pressable / WordPress VIP ¦ Hosting ¦ head x-powered-by=WordPress VIP → WordPress
Acquia ¦ Hosting ¦ head x-ah-environment → Drupal
Platform.sh ¦ Hosting ¦ head x-platform-server
Replit ¦ Hosting ¦ head server=^Replit ¦ url \.repl\.co|\.replit\.app
Lovable ¦ Site builder ¦ url cdn\.gpteng\.co|lovable(?:\.app|-uploads) → React
Plesk ¦ Hosting panel ¦ head x-powered-by=PleskLin|PleskWin
cPanel ¦ Hosting panel ¦ head server=^cpsrvd
Discourse ¦ Forum ¦ gen ^Discourse ?([\d.]*) ¦ head x-discourse-route → Ruby on Rails, Ember.js
phpBB ¦ Forum ¦ cook ^phpbb3?_ ¦ html Powered by .{0,40}phpBB → PHP
vBulletin ¦ Forum ¦ gen ^vBulletin ?([\d.]*) ¦ cook ^bb_?(?:lastvisit|sessionhash) → PHP
XenForo ¦ Forum ¦ html id="XF"|data-xf-init ¦ cook ^xf_ → PHP
MyBB ¦ Forum ¦ cook ^mybb\[ ¦ html Powered By .{0,60}MyBB → PHP
Invision Community ¦ Forum ¦ cook ^ips4_ ¦ html ipsLayout_ → PHP
NodeBB ¦ Forum ¦ head x-powered-by=NodeBB → Node.js
Flarum ¦ Forum ¦ html id="flarum- → PHP
Lemmy ¦ Forum ¦ html lemmy-site|lemmy-ui
Mastodon ¦ Social network ¦ html id="mastodon"|data-props=.*mastodon ¦ head server=^Mastodon → Ruby on Rails, React
Misskey ¦ Social network ¦ meta application-name=Misskey
PeerTube ¦ Video ¦ meta platform=PeerTube|generator=PeerTube ¦ html peertube → Angular
MediaWiki ¦ Wiki ¦ gen ^MediaWiki ([\d.]+\S*) ¦ html mw-(?:body|page-container) ¦ url /load\.php\?.*modules= → PHP
DokuWiki ¦ Wiki ¦ gen ^DokuWiki → PHP
Confluence ¦ Wiki ¦ meta confluence-request-time=. ¦ head x-confluence-request-time ¦ html id="confluence- → Java
XWiki ¦ Wiki ¦ html data-xwiki- → Java
BookStack ¦ Wiki ¦ cook ^bookstack_session → Laravel
Outline ¦ Wiki ¦ html window\.env = .*outline
Notion ¦ Wiki ¦ html notion-html|class="notion ¦ url notion-static\.com
Moodle ¦ Learning platform ¦ cook ^MoodleSession ¦ html M\.cfg = \{"wwwroot → PHP
Canvas LMS ¦ Learning platform ¦ head x-canvas-meta ¦ cook ^_normandy_session → Ruby on Rails
Open edX ¦ Learning platform ¦ cook ^edxloggedin ¦ url /static/(?:studio|lms)/ → Django
Jira ¦ Project management ¦ meta application-name=JIRA ¦ head x-arequestid ¦ cook ^atlassian\.xsrf\.token → Java
GitLab ¦ Development ¦ cook ^_gitlab_session ¦ meta og:site_name=^GitLab ¦ head x-gitlab-meta → Ruby on Rails, Vue.js
Gitea ¦ Development ¦ cook ^i_like_gitea ¦ html Powered by Gitea|window\.config = \{[\s\S]{0,200}?appVer: '([\d.]+) → Go
Forgejo ¦ Development ¦ cook ^i_like_forgejo ¦ meta keywords=forgejo → Go
Jenkins ¦ Development ¦ head x-jenkins=([\d.]+) ¦ head x-hudson → Java
SonarQube ¦ Development ¦ html <title>SonarQube → Java
Grafana ¦ Monitoring ¦ html grafanaBootData|<title>Grafana ¦ cook ^grafana_session → Go, React
Kibana ¦ Monitoring ¦ head kbn-name ¦ html kbn-injected-metadata → Node.js
Nextcloud ¦ File sharing ¦ html data-requesttoken= ¦ cook ^nc_(?:sameSite|username|token) → PHP
ownCloud ¦ File sharing ¦ html <title>\s*ownCloud → PHP
Roundcube ¦ Webmail ¦ cook ^roundcube_sess ¦ html rcmail\. → PHP
Zimbra ¦ Webmail ¦ cook ^ZM_(?:TEST|LOGIN_CSRF) → Java
Outlook on the web ¦ Webmail ¦ head x-owa-version=([\d.]+) ¦ url /owa/auth/ → ASP.NET
phpMyAdmin ¦ Administration ¦ cook ^phpMyAdmin ¦ html <title>\s*phpMyAdmin → PHP
Odoo ¦ Business software ¦ gen ^Odoo ¦ html odoo\.|o_main_navbar ¦ url /web/assets/ → Python
ERPNext / Frappe ¦ Business software ¦ html frappe\. ¦ url /assets/frappe/ → Python
Salesforce ¦ Business software ¦ url \.(?:force|salesforce|my\.site)\.com ¦ cook ^sfdc- ¦ html siteforce
ServiceNow ¦ Business software ¦ cook ^glide_ ¦ url \.service-now\.com
Zendesk ¦ Support ¦ url (?:static|assets)\.zdassets\.com ¦ conn \.zendesk\.com
Intercom ¦ Chat ¦ url widget\.intercom\.io|js\.intercomcdn\.com ¦ js intercomSettings
Crisp ¦ Chat ¦ url client\.crisp\.chat
Tawk.to ¦ Chat ¦ url embed\.tawk\.to
Drift ¦ Chat ¦ url js\.driftt\.com
LiveChat ¦ Chat ¦ url cdn\.livechatinc\.com
Olark ¦ Chat ¦ url static\.olark\.com
Freshchat / Freshdesk ¦ Chat ¦ url wchat\.freshchat\.com|widget\.freshworks\.com
Tidio ¦ Chat ¦ url code\.tidio\.co
Chatwoot ¦ Chat ¦ js chatwootSDK ¦ url /packs/js/sdk\.js
Google Analytics ¦ Analytics ¦ url google-analytics\.com/(?:analytics|ga)\.js|googletagmanager\.com/gtag/js ¦ html \bgtag\(|ga\('create' ¦ conn (?:www|region\d)\.google-analytics\.com
Google Tag Manager ¦ Tag manager ¦ url googletagmanager\.com/(?:gtm\.js|ns\.html) ¦ html GTM-[A-Z0-9]{4,}
Google Ads ¦ Advertising ¦ url googleadservices\.com|googlesyndication\.com|doubleclick\.net
Google Optimize ¦ A/B testing ¦ url googleoptimize\.com
Google Sign-In ¦ Authentication ¦ url accounts\.google\.com/gsi/client|apis\.google\.com/js/platform\.js
Matomo ¦ Analytics ¦ url /(?:matomo|piwik)\.(?:js|php) ¦ html _paq\.push ¦ cook ^_pk_(?:id|ses)
Plausible ¦ Analytics ¦ url plausible\.io/js|/js/plausible(?:\.[\w-]+)*\.js
Umami ¦ Analytics ¦ html data-website-id="[0-9a-f-]{36} ¦ url umami\.(?:is|js)
Fathom ¦ Analytics ¦ url cdn\.usefathom\.com
Simple Analytics ¦ Analytics ¦ url scripts\.simpleanalyticscdn\.com
GoatCounter ¦ Analytics ¦ url gc\.zgo\.at
Mixpanel ¦ Analytics ¦ url cdn\.mxpnl\.com ¦ js mixpanel.com ¦ conn api(?:-js)?\.mixpanel\.com
Amplitude ¦ Analytics ¦ url cdn\.amplitude\.com ¦ conn api2?\.amplitude\.com ¦ js amplitude-js
Segment ¦ Analytics ¦ url cdn\.segment\.(?:com|io) ¦ conn api\.segment\.io
PostHog ¦ Analytics ¦ js posthog-js ¦ js $feature_flag_called ¦ conn (?:\w+\.i|app|eu)\.posthog\.com
Heap ¦ Analytics ¦ url cdn\.heapanalytics\.com
Adobe Analytics ¦ Analytics ¦ url \.(?:sc\.)?omtrdc\.net|AppMeasurement ¦ cook ^s_(?:cc|sq|vi)$|^AMCV_
Adobe Experience Platform Tags ¦ Tag manager ¦ url assets\.adobedtm\.com
Tealium ¦ Tag manager ¦ url tags\.tiqcdn\.com|utag\.js
Piano Analytics / AT Internet ¦ Analytics ¦ url tag\.aticdn\.net|\.xiti\.com
Contentsquare ¦ Analytics ¦ url t\.contentsquare\.net
Hotjar ¦ Analytics ¦ url static\.hotjar\.com ¦ html _hjSettings
Microsoft Clarity ¦ Analytics ¦ url www\.clarity\.ms ¦ html clarity\.ms/tag
FullStory ¦ Analytics ¦ url (?:edge\.)?fullstory\.com/s/fs\.js
LogRocket ¦ Analytics ¦ url cdn\.(?:logrocket|lr-in|lgrckt-in)\. ¦ js LogRocket
Crazy Egg ¦ Analytics ¦ url script\.crazyegg\.com
Mouseflow ¦ Analytics ¦ url cdn\.mouseflow\.com
Yandex Metrica ¦ Analytics ¦ url mc\.yandex\.(?:ru|com) ¦ html ym\(\d+
Baidu Tongji ¦ Analytics ¦ url hm\.baidu\.com
Quantcast ¦ Analytics ¦ url secure\.quantserve\.com
comScore ¦ Analytics ¦ url (?:sb|b)\.scorecardresearch\.com
Chartbeat ¦ Analytics ¦ url static\.chartbeat\.com
New Relic ¦ Monitoring ¦ html NREUM ¦ url js-agent\.newrelic\.com ¦ js NREUM
Datadog RUM ¦ Monitoring ¦ url www\.datadoghq-browser-agent\.com ¦ js datadogRum ¦ js dd_s
Dynatrace ¦ Monitoring ¦ cook ^dt(?:Cookie|Sa|Pc) ¦ url ruxitagentjs
AppDynamics ¦ Monitoring ¦ cook ^ADRUM ¦ url adrum
Elastic APM ¦ Monitoring ¦ js elasticApm
Sentry ¦ Monitoring ¦ js __SENTRY__ ¦ js sentry.javascript ¦ url browser\.sentry-cdn\.com(?:/([\d.]+))? ¦ conn \.ingest\.(?:\w+\.)?sentry\.io ¦ jsv SENTRY_RELEASE|sentry\.javascript\.\w+[\s\S]{0,60}?"(\d+\.\d+\.\d+)"
Bugsnag ¦ Monitoring ¦ url d2wy8f7a9ursnm\.cloudfront\.net ¦ js bugsnag.com ¦ js Bugsnag.start
Rollbar ¦ Monitoring ¦ js _rollbarConfig ¦ js rollbar.com ¦ conn api\.rollbar\.com
Raygun ¦ Monitoring ¦ url cdn\.raygun\.io
Optimizely ¦ A/B testing ¦ url cdn\.optimizely\.com
VWO ¦ A/B testing ¦ url dev\.visualwebsiteoptimizer\.com
AB Tasty ¦ A/B testing ¦ url try\.abtasty\.com
LaunchDarkly ¦ Feature flags ¦ js launchdarkly- ¦ conn \.launchdarkly\.com
Statsig ¦ Feature flags ¦ js statsig-js ¦ conn (?:statsigapi|featureassets)\.
Unleash ¦ Feature flags ¦ js unleash-client
Meta Pixel ¦ Advertising ¦ url connect\.facebook\.net/.*fbevents\.js ¦ html fbq\(
TikTok Pixel ¦ Advertising ¦ url analytics\.tiktok\.com
LinkedIn Insight ¦ Advertising ¦ url snap\.licdn\.com
X Pixel ¦ Advertising ¦ url static\.ads-twitter\.com
Pinterest Tag ¦ Advertising ¦ url s\.pinimg\.com/ct
Snap Pixel ¦ Advertising ¦ url sc-static\.net/scevent
Microsoft Advertising ¦ Advertising ¦ url bat\.bing\.com
Criteo ¦ Advertising ¦ url \.criteo\.(?:com|net)
Taboola ¦ Advertising ¦ url \.taboola\.com
Outbrain ¦ Advertising ¦ url \.outbrain\.com
Prebid ¦ Advertising ¦ js prebid ¦ url prebid
Amazon Ads ¦ Advertising ¦ url \.amazon-adsystem\.com
OneTrust ¦ Consent ¦ url cdn\.cookielaw\.org|otSDKStub ¦ cook ^OptanonConsent
Cookiebot ¦ Consent ¦ url consent\.cookiebot\.com ¦ cook ^CookieConsent$
Didomi ¦ Consent ¦ url sdk\.privacy-center\.org ¦ cook ^didomi_token
Axeptio ¦ Consent ¦ url static\.axept\.io
Usercentrics ¦ Consent ¦ url app\.usercentrics\.eu
TrustArc ¦ Consent ¦ url consent\.trustarc\.com
Tarteaucitron ¦ Consent ¦ url tarteaucitron ¦ js tarteaucitron
Osano ¦ Consent ¦ url cmp\.osano\.com ¦ js cookieconsent
Complianz ¦ Consent ¦ url /plugins/complianz → WordPress
iubenda ¦ Consent ¦ url cdn\.iubenda\.com
Stripe ¦ Payment ¦ url js\.stripe\.com ¦ conn api\.stripe\.com ¦ js js.stripe.com
PayPal ¦ Payment ¦ url (?:www\.)?paypal(?:objects)?\.com ¦ js paypal.Buttons
Adyen ¦ Payment ¦ url checkoutshopper-live ¦ js AdyenCheckout ¦ js adyen-checkout
Braintree ¦ Payment ¦ url js\.braintreegateway\.com
Klarna ¦ Payment ¦ url \.klarna(?:cdn|services)?\.(?:com|net)
Square ¦ Payment ¦ url (?:web|js)\.squarecdn\.com|squareup\.com
Checkout.com ¦ Payment ¦ url cdn\.checkout\.com
Mollie ¦ Payment ¦ url js\.mollie\.com
Razorpay ¦ Payment ¦ url checkout\.razorpay\.com
Apple Pay ¦ Payment ¦ js ApplePaySession
Google Pay ¦ Payment ¦ url pay\.google\.com/gp/p/js
Paddle ¦ Payment ¦ url cdn\.paddle\.com
Lemon Squeezy ¦ Payment ¦ url assets\.lemonsqueezy\.com
Auth0 ¦ Authentication ¦ js auth0-spa-js ¦ js auth0.com ¦ conn \.auth0\.com
Okta ¦ Authentication ¦ js OktaAuth ¦ url \.oktacdn\.com ¦ conn \.okta\.com
Clerk ¦ Authentication ¦ js __clerk ¦ conn \.clerk\.(?:accounts\.dev|com) ¦ cook ^__clerk
Keycloak ¦ Authentication ¦ js kc-callback- ¦ url /realms/|/resources/.*/login/keycloak ¦ cook ^KC_RESTART|^AUTH_SESSION_ID → Java
NextAuth / Auth.js ¦ Authentication ¦ cook ^(?:__Secure-|__Host-)?(?:next-auth|authjs)\. ¦ js next-auth
Microsoft identity (MSAL) ¦ Authentication ¦ js msal.browser ¦ js msal.js ¦ conn login\.microsoftonline\.com
WorkOS ¦ Authentication ¦ conn api\.workos\.com
Google reCAPTCHA ¦ CAPTCHA ¦ url (?:google|recaptcha|gstatic)\.(?:com|net)/recaptcha ¦ html class="g-recaptcha
hCaptcha ¦ CAPTCHA ¦ url (?:js|newassets)\.hcaptcha\.com|hcaptcha\.com/1/api\.js ¦ html class="h-captcha
Friendly Captcha ¦ CAPTCHA ¦ html class="frc-captcha ¦ js friendly-challenge
Arkose Labs ¦ CAPTCHA ¦ url (?:client-api|\w+)\.(?:arkoselabs|funcaptcha)\.com
GeeTest ¦ CAPTCHA ¦ url static\.geetest\.com|\.geetest\.com/
DataDome ¦ Bot protection ¦ head x-datadome ¦ cook ^datadome$ ¦ url js\.datadome\.co
HUMAN (PerimeterX) ¦ Bot protection ¦ cook ^_px(?:hd|vid|3|2)?$ ¦ url client\.(?:perimeterx|px-cloud)\.net ¦ js _pxAppId
Imperva ¦ Bot protection ¦ cook ^(?:incap_ses|visid_incap|nlbi|reese84) ¦ head x-iinfo ¦ html _Incapsula_Resource
F5 BIG-IP ¦ Load balancer ¦ cook ^BIGip|^TS[0-9a-f]{6,} ¦ head server=^BigIP
Kasada ¦ Bot protection ¦ head x-kpsdk-ct ¦ js kpsdk
Sucuri ¦ Bot protection ¦ head x-sucuri-id ¦ head server=^Sucuri
Wordfence ¦ Bot protection ¦ cook ^wfvt_|^wordfence_ ¦ html Generated by Wordfence → WordPress
ModSecurity ¦ Firewall ¦ head server=mod_security|NOYB
Algolia ¦ Search ¦ js algoliasearch ¦ conn \.algolia(?:net)?\.(?:com|net) ¦ url cdn\.jsdelivr\.net/npm/algoliasearch
DocSearch ¦ Search ¦ js DocSearch ¦ html DocSearch → Algolia
Meilisearch ¦ Search ¦ js X-Meilisearch- ¦ js meilisearch-js
Typesense ¦ Search ¦ js X-TYPESENSE-API-KEY
Elasticsearch / Elastic App Search ¦ Search ¦ js elastic-app-search
Pagefind ¦ Search ¦ url /pagefind/ ¦ js /pagefind/
Lunr ¦ Search ¦ js lunr.tokenizer ¦ url lunr(?:\.min)?\.js
Disqus ¦ Comments ¦ url \.disqus\.com ¦ html disqus_thread
Giscus ¦ Comments ¦ url giscus\.app
Utterances ¦ Comments ¦ url utteranc\.es
YouTube ¦ Video ¦ url (?:www\.)?youtube(?:-nocookie)?\.com/(?:embed|iframe_api)|i\.ytimg\.com
Vimeo ¦ Video ¦ url player\.vimeo\.com|f\.vimeocdn\.com
Dailymotion ¦ Video ¦ url (?:www|geo)\.dailymotion\.com
Wistia ¦ Video ¦ url fast\.wistia\.(?:com|net)
Mux ¦ Video ¦ url (?:image|stream)\.mux\.com ¦ tag mux-player
JW Player ¦ Video ¦ url (?:cdn|content)\.jwplayer\.com|jwplatform
Brightcove ¦ Video ¦ url players\.brightcove\.net
Video.js ¦ Video ¦ js VIDEOJS ¦ js vjs- ¦ html class="[^"]*video-js ¦ jsv Video\.js (\d+\.\d+\.\d+)
hls.js ¦ Video ¦ js hlsFragLoaded ¦ js hlsManifestParsed ¦ url hls(?:\.min)?\.js
dash.js ¦ Video ¦ url dash\.all(?:\.min)?\.js ¦ js dashjs
Shaka Player ¦ Video ¦ js shaka.Player ¦ url shaka-player
Twitch ¦ Video ¦ url player\.twitch\.tv|embed\.twitch\.tv
Spotify ¦ Audio ¦ url open\.spotify\.com/embed
SoundCloud ¦ Audio ¦ url w\.soundcloud\.com
Cloudinary ¦ Images ¦ url res\.cloudinary\.com
imgix ¦ Images ¦ url \.imgix\.net
ImageKit ¦ Images ¦ url ik\.imagekit\.io
Cloudimage ¦ Images ¦ url \.cloudimg\.io
Mailchimp ¦ Marketing ¦ url \.(?:list-manage|mailchimp)\.com|chimpstatic\.com
Klaviyo ¦ Marketing ¦ url static\.klaviyo\.com
Brevo ¦ Marketing ¦ url sibautomation\.com|\.sibforms\.com
HubSpot ¦ Marketing ¦ url js\.(?:hs-scripts|hs-analytics|hsforms)\.(?:com|net) ¦ cook ^hubspotutk
Marketo ¦ Marketing ¦ url munchkin\.marketo\.net
Salesforce Marketing Cloud (Pardot) ¦ Marketing ¦ url pi\.pardot\.com
ActiveCampaign ¦ Marketing ¦ url trackcmp\.net
Braze ¦ Marketing ¦ js braze.com ¦ js appboy ¦ conn \.braze\.(?:com|eu)
OneSignal ¦ Push ¦ url cdn\.onesignal\.com
Typeform ¦ Forms ¦ url embed\.typeform\.com
Calendly ¦ Scheduling ¦ url assets\.calendly\.com
Trustpilot ¦ Reviews ¦ url widget\.trustpilot\.com
AddThis / ShareThis ¦ Social ¦ url s7\.addthis\.com|platform-api\.sharethis\.com
Facebook SDK ¦ Social ¦ url connect\.facebook\.net/.*sdk\.js
X widgets ¦ Social ¦ url platform\.(?:twitter|x)\.com/widgets\.js
Instagram embeds ¦ Social ¦ url www\.instagram\.com/embed\.js
AccessiBe ¦ Accessibility ¦ url acsbapp?\.com
UserWay ¦ Accessibility ¦ url cdn\.userway\.org
MetaMask / EIP-1193 ¦ Web3 ¦ js eth_requestAccounts
ethers.js ¦ Web3 ¦ js ethers.js ¦ js ethers/
web3.js ¦ Web3 ¦ js web3.js ¦ js web3-eth
viem / wagmi ¦ Web3 ¦ js wagmi.store ¦ js viem@
WalletConnect ¦ Web3 ¦ conn \.walletconnect\.(?:org|com)
Solana web3 ¦ Web3 ¦ js @solana/web3.js
TensorFlow.js ¦ Machine learning ¦ js tensorflow/tfjs ¦ js @tensorflow/tfjs
ONNX Runtime Web ¦ Machine learning ¦ js ort-wasm ¦ js onnxruntime
Transformers.js ¦ Machine learning ¦ js @huggingface/transformers ¦ js @xenova/transformers
MediaPipe ¦ Machine learning ¦ js @mediapipe/ ¦ url @mediapipe/
OpenAI API ¦ Machine learning ¦ conn api\.openai\.com
Anthropic API ¦ Machine learning ¦ conn api\.anthropic\.com
Google Workspace ¦ E-mail ¦ dns MX=(?:aspmx|googlemail|smtp)\.(?:l\.)?google(?:mail)?\.com
Microsoft 365 ¦ E-mail ¦ dns MX=mail\.protection\.outlook\.com
Proton Mail ¦ E-mail ¦ dns MX=protonmail\.ch
Zoho Mail ¦ E-mail ¦ dns MX=zoho\.
Fastmail ¦ E-mail ¦ dns MX=messagingengine\.com
iCloud Mail ¦ E-mail ¦ dns MX=mail\.icloud\.com
Amazon SES ¦ E-mail ¦ dns TXT=include:amazonses\.com ¦ dns MX=amazonaws\.com
SendGrid ¦ E-mail ¦ dns TXT=include:sendgrid\.net
Mailgun ¦ E-mail ¦ dns TXT=include:mailgun\.org
Let's Encrypt ¦ Certificate ¦ cert Let's Encrypt
Google Trust Services ¦ Certificate ¦ cert Google Trust Services
DigiCert ¦ Certificate ¦ cert DigiCert
Sectigo ¦ Certificate ¦ cert Sectigo|COMODO
GlobalSign ¦ Certificate ¦ cert GlobalSign
Amazon Certificate Manager ¦ Certificate ¦ cert Amazon RSA|Amazon ECDSA|^Amazon
Apache Traffic Server ¦ Server ¦ head server=^ATS(?:/([\d.]+))? ¦ head via=ApacheTrafficServer
lighttpd ¦ Server ¦ head server=^lighttpd(?:/([\d.]+))?
H2O ¦ Server ¦ head server=^h2o(?:/([\w.-]+))?$
Angie ¦ Server ¦ head server=^Angie(?:/([\d.]+))?
freenginx ¦ Server ¦ head server=^freenginx(?:/([\d.]+))?
Cherokee ¦ Server ¦ head server=^Cherokee(?:/([\d.]+))?
Hiawatha ¦ Server ¦ head server=^Hiawatha(?: v([\d.]+))?
thttpd / mini_httpd ¦ Server ¦ head server=^(?:thttpd|mini_httpd)(?:/([\d.]+))?
OpenBSD httpd ¦ Server ¦ head server=^OpenBSD httpd
Monkey ¦ Server ¦ head server=^Monkey(?:/([\d.]+))?
Zeus Web Server ¦ Server ¦ head server=^Zeus(?:/([\d._]+))?
IBM HTTP Server ¦ Server ¦ head server=^IBM_HTTP_Server(?:/([\d.]+))?
Oracle HTTP Server ¦ Server ¦ head server=Oracle-(?:HTTP|Application)-Server
HCL Domino ¦ Server ¦ head server=^Lotus-Domino
Microsoft HTTPAPI ¦ Server ¦ head server=^Microsoft-HTTPAPI/([\d.]+)
Kestrel ¦ Server ¦ head server=^Kestrel → ASP.NET Core
Werkzeug ¦ Server ¦ head server=^Werkzeug(?:/([\d.]+))? → Python
Python wsgiref ¦ Server ¦ head server=^WSGIServer/([\d.]+) → Python
Python http.server ¦ Server ¦ head server=^SimpleHTTP/[\d.]+ Python/([\d.]+) → Python
Hypercorn ¦ Server ¦ head server=^hypercorn → Python
Granian ¦ Server ¦ head server=^granian → Python
Daphne ¦ Server ¦ head server=^daphne → Python
aiohttp ¦ Server ¦ head server=aiohttp/([\d.]+) → Python
CherryPy ¦ Server ¦ head server=^CherryPy/([\d.]+) → Python
Twisted ¦ Server ¦ head server=^TwistedWeb/([\d.]+) → Python
Zope ¦ Server ¦ head server=^Zope → Python
WEBrick ¦ Server ¦ head server=^WEBrick/([\d.]+) → Ruby
Thin ¦ Server ¦ head server=^thin(?: ([\d.]+))? → Ruby
Mongrel ¦ Server ¦ head server=^Mongrel(?: ([\d.]+))? → Ruby
Yaws ¦ Server ¦ head server=^Yaws(?: ([\d.]+))? → Erlang
MochiWeb ¦ Server ¦ head server=MochiWeb/([\d.]+) → Erlang
Erlang inets ¦ Server ¦ head server=^inets/([\d.]+) → Erlang
Warp ¦ Server ¦ head server=^Warp/([\d.]+) → Haskell
Snap ¦ Server ¦ head server=^Snap/([\d.]+) → Haskell
Happstack ¦ Server ¦ head server=^Happstack/([\d.]+) → Haskell
Mojolicious ¦ Framework ¦ head server=^Mojolicious → Perl
Dancer ¦ Framework ¦ head x-powered-by=Perl Dancer2? ([\d.]+) → Perl
Catalyst ¦ Framework ¦ head x-catalyst=([\d.]+) → Perl
AOLserver / NaviServer ¦ Server ¦ head server=^(?:AOLserver|NaviServer)(?:/([\d.]+))? → Tcl
Hunchentoot ¦ Server ¦ head server=^Hunchentoot(?: ([\d.]+))? → Common Lisp
Racket web server ¦ Server ¦ head server=^Racket → Racket
Ocsigen ¦ Framework ¦ head server=^Ocsigen → OCaml
Seaside ¦ Framework ¦ gen ^Seaside → Smalltalk
Drogon ¦ Framework ¦ head server=^drogon/([\d.]+) → C++
Crow ¦ Framework ¦ head server=^Crow/ → C++
CppCMS ¦ Framework ¦ head x-powered-by=^CppCMS/([\d.]+) → C++
Wt ¦ Framework ¦ head server=^wt/([\d.]+) → C++
Rocket ¦ Framework ¦ head server=^Rocket$ → Rust
Leptos ¦ Framework ¦ html data-leptos|leptos-hk ¦ js leptos → Rust, WebAssembly
Dioxus ¦ Framework ¦ html data-dioxus-id|id="dioxus ¦ js dioxus → Rust, WebAssembly
Kemal ¦ Framework ¦ head x-powered-by=^Kemal → Crystal
Ktor ¦ Framework ¦ head server=^ktor-server(?:/([\d.]+))? → Kotlin
Akka HTTP ¦ Server ¦ head server=^akka-http/([\d.]+) → Scala
Pekko HTTP ¦ Server ¦ head server=^pekko-http/([\d.]+) → Scala
Lift ¦ Framework ¦ head x-lift-version=([\w.-]+) → Scala
Netty ¦ Server ¦ head server=^Netty(?:/([\d.]+))? → Java
GlassFish ¦ Server ¦ head server=GlassFish(?: Server Open Source Edition)?\s*([\d.]+)? → Java
Payara ¦ Server ¦ head server=^Payara(?: Server)?\s*([\d.]+)? → Java
Resin ¦ Server ¦ head server=^Resin/([\d.]+) → Java
Apache Wicket ¦ Framework ¦ html wicket-ajax|<wicket: ¦ js Wicket.Ajax → Java
ZK ¦ Framework ¦ url /zkau/ → Java
ServiceStack ¦ Framework ¦ head x-powered-by=ServiceStack/([\d.]+) → .NET
Nancy ¦ Framework ¦ head nancy-version=([\d.]+) → .NET
Mono ¦ Runtime ¦ head server=Mono\.WebServer|mod_mono/([\d.]+) → .NET
Classic ASP ¦ Framework ¦ cook ^ASPSESSIONID
Adobe ColdFusion ¦ Framework ¦ cook ^(?:CFID|CFTOKEN|CFAUTHORIZATION_)
Lucee ¦ Framework ¦ head x-lucee-version=([\d.]+)
WebObjects ¦ Framework ¦ head x-webobjects-loadaverage ¦ url /cgi-bin/WebObjects/ → Java
4D ¦ Server ¦ head server=^4D/([\d.]+)
Lasso ¦ Framework ¦ head server=Lasso/([\d.]+)
FuelPHP ¦ Framework ¦ cook ^fuelcid$ → PHP
Zend / Laminas ¦ Framework ¦ head x-powered-by=Zend Framework|Laminas → PHP
Oracle APEX ¦ Framework ¦ html apex\.(?:env|server|page)|id="apex_layout|/i/apex_ui/ ¦ cook ^ORA_WWV_
SAP NetWeaver ¦ Server ¦ head server=^SAP NetWeaver Application Server(?: ([\d.]+))?
SAP UI5 ¦ UI library ¦ url sap-ui-core|/openui5/ ¦ js sap.ui.core
OutSystems ¦ Framework ¦ url /moduleservices/moduleversioninfo|OutSystems(?:UI|Platform) ¦ js OutSystemsUI
Mendix ¦ Framework ¦ html mxclientsystem|mx-name- ¦ url mxclientsystem/mxui
Pega ¦ Business software ¦ url /prweb/
Power Pages ¦ CMS ¦ url content\.powerapps\.com ¦ head x-ms-portal-app
uniGUI ¦ Framework ¦ html uniGUI → Delphi
Sencha Ext JS ¦ UI library ¦ url /ext-all(?:-debug)?\.js ¦ js Ext.define
Dojo ¦ Library ¦ url /dojo/dojo\.js ¦ html data-dojo-(?:type|config)
MooTools ¦ Library ¦ jsv MooTools\s*=\s*\{\s*version:\s*["']([\d.]+) ¦ url mootools
Prototype ¦ Library ¦ jsv Prototype JavaScript framework, version ([\d.]+) ¦ url /prototype(?:-([\d.]+))?(?:\.min)?\.js
script.aculo.us ¦ Library ¦ url scriptaculous
YUI ¦ Library ¦ js YUI_config ¦ url yui(?:aws)?\.yahooapis\.com|/yui(?:-min)?\.js
jQuery Mobile ¦ UI library ¦ url jquery\.mobile(?:-([\d.]+))?
Aurelia ¦ Framework ¦ js aurelia-framework ¦ html \saurelia-app=
Inferno ¦ Library ¦ js infernojs.org
Handlebars ¦ Library ¦ js Handlebars.template ¦ jsv handlebars v([\d.]+)
DataTables ¦ UI library ¦ jsv DataTables ([\d]+\.[\d.]+) ¦ url datatables\.net|jquery\.dataTables
AG Grid ¦ UI library ¦ js ag-theme- ¦ html class="[^"]*ag-theme-
FullCalendar ¦ UI library ¦ jsv FullCalendar (?:Core Package )?v([\d.]+) ¦ html class="[^"]*\bfc-daygrid
Select2 ¦ UI library ¦ html class="[^"]*select2-(?:container|hidden) ¦ url /select2(?:\.full)?(?:\.min)?\.js
flatpickr ¦ UI library ¦ js flatpickr-calendar
PDF.js ¦ Library ¦ js PDFWorker ¦ url pdf\.worker(?:\.min)?\.m?js
SheetJS ¦ Library ¦ js sheetjs.com ¦ url /xlsx(?:\.full|\.core)?(?:\.min)?\.js
Tesseract.js ¦ Machine learning ¦ js tesseract-core ¦ url tesseract(?:\.min)?\.js
Popper ¦ Library ¦ js data-popper-placement ¦ url popper(?:\.min)?\.js
Tippy.js ¦ UI library ¦ js tippy-box
AOS ¦ Library ¦ html \sdata-aos=
Lenis ¦ Library ¦ js lenis-smooth ¦ js lenis-stopped
ScrollMagic ¦ Library ¦ js ScrollMagic.Scene
Barba.js ¦ Library ¦ html \sdata-barba=
Fancybox ¦ UI library ¦ js fancybox__container ¦ url fancybox
PhotoSwipe ¦ UI library ¦ js pswp__ ¦ html class="pswp
Owl Carousel ¦ UI library ¦ js owl.carousel ¦ html class="[^"]*owl-carousel
Splide ¦ UI library ¦ js splide__track ¦ html class="[^"]*splide__
Embla Carousel ¦ UI library ¦ html class="[^"]*embla__
Fabric.js ¦ Graphics ¦ js fabric.Canvas ¦ url /fabric(?:\.min)?\.js
Konva ¦ Graphics ¦ js Konva.Stage ¦ js konvajs.org
p5.js ¦ Graphics ¦ jsv p5\.js v([\d.]+) ¦ url /p5(?:\.min)?\.js
Vega ¦ Graphics ¦ js vega.github.io/schema
Cytoscape.js ¦ Graphics ¦ js js.cytoscape.org ¦ js cytoscape-
vis.js ¦ Graphics ¦ js visjs.org ¦ js vis-network
Excalidraw ¦ Editor ¦ js excalidraw.com
tldraw ¦ Editor ¦ js tldraw.com
Lexical ¦ Editor ¦ html data-lexical-editor ¦ js lexicalEditor
Slate ¦ Editor ¦ html data-slate-editor ¦ js data-slate-node
Editor.js ¦ Editor ¦ js codex-editor
Froala ¦ Editor ¦ js froala ¦ html class="[^"]*fr-view
Yjs ¦ Library ¦ js __ $YJS$ __
Automerge ¦ Library ¦ js automerge_wasm
Howler.js ¦ Audio ¦ jsv howler\.js v([\d.]+) ¦ js howlerjs.com
Tone.js ¦ Audio ¦ js Tone.js
wavesurfer.js ¦ Audio ¦ js wavesurfer.js
WebRTC ¦ API ¦ js RTCPeerConnection
Pusher ¦ API ¦ conn \.pusher(?:app)?\.com ¦ url js\.pusher\.com/([\d.]+)
Ably ¦ API ¦ conn \.ably(?:-realtime)?\.(?:io|com|net)
PubNub ¦ API ¦ conn \.pndsn\.com
Liveblocks ¦ API ¦ conn \.liveblocks\.io
LiveKit ¦ API ¦ js livekit-client ¦ conn \.livekit\.(?:cloud|io)
Agora ¦ API ¦ js AgoraRTC
Twilio ¦ API ¦ conn \.twilio\.com
Daily ¦ API ¦ conn \.daily\.co
Jitsi Meet ¦ Video ¦ html <title>Jitsi Meet|jitsi-meet ¦ js JitsiMeetJS
BigBlueButton ¦ Video ¦ html <title>BigBlueButton
Textpattern ¦ CMS ¦ gen ^Textpattern → PHP
Movable Type ¦ CMS ¦ gen ^Movable Type(?: Pro)?(?: ([\d.]+))? → Perl
Serendipity ¦ CMS ¦ gen ^Serendipity(?: v\.([\d.]+))? → PHP
Dotclear ¦ CMS ¦ gen ^Dotclear → PHP
b2evolution ¦ CMS ¦ gen ^b2evolution(?: ([\d.]+))? → PHP
XOOPS ¦ CMS ¦ gen ^XOOPS → PHP
CMS Made Simple ¦ CMS ¦ gen ^CMS Made Simple → PHP
Silverstripe ¦ CMS ¦ gen ^Silverstripe(?: CMS)?(?: ([\d.]+))? → PHP
Bolt CMS ¦ CMS ¦ gen ^Bolt$ → PHP
Grav ¦ CMS ¦ gen ^GravCMS → PHP
Pimcore ¦ CMS ¦ head x-powered-by=^pimcore → PHP
Neos ¦ CMS ¦ head x-flow-powered=Neos(?:/([\d.]+))? ¦ html neos\.io → PHP
Ibexa / eZ Publish ¦ CMS ¦ gen ^(?:eZ P|Ibexa) ¦ head x-powered-by=eZ P|Ibexa → PHP
Contenido ¦ CMS ¦ gen ^CMS CONTENIDO(?: ([\d.]+))? → PHP
REDAXO ¦ CMS ¦ gen ^REDAXO → PHP
Typecho ¦ CMS ¦ gen ^Typecho(?: ([\d.]+))? → PHP
Z-BlogPHP ¦ CMS ¦ gen ^Z-BlogPHP(?: ([\d.]+))? → PHP
emlog ¦ CMS ¦ gen ^emlog(?: ([\w.]+))? → PHP
Discuz! ¦ Forum ¦ gen ^Discuz!(?: ([\w.]+))? → PHP
Halo ¦ CMS ¦ gen ^Halo(?: ([\d.]+))? → Java
EmpireCMS ¦ CMS ¦ gen ^EmpireCMS → PHP
Orchard ¦ CMS ¦ gen ^Orchard → .NET
Sitefinity ¦ CMS ¦ gen ^Sitefinity(?: ([\d.]+))? → .NET
Optimizely CMS (Episerver) ¦ CMS ¦ gen ^EPiServer ¦ cook ^\.?EPiStateMarker|^EPi: → .NET
mojoPortal ¦ CMS ¦ gen ^mojoPortal → .NET
Magnolia ¦ CMS ¦ gen ^Magnolia ¦ head x-magnolia-registration → Java
OpenCms ¦ CMS ¦ head server=OpenCms(?:/([\d.]+))? → Java
Jahia ¦ CMS ¦ gen ^Jahia(?: ([\d.]+))? ¦ head x-jahia → Java
CoreMedia ¦ CMS ¦ gen ^CoreMedia → Java
FirstSpirit ¦ CMS ¦ gen ^FirstSpirit → Java
Publii ¦ CMS ¦ gen ^Publii
Nanoc ¦ Static site generator ¦ gen ^nanoc(?: ([\d.]+))? → Ruby
Middleman ¦ Static site generator ¦ gen ^Middleman → Ruby
Antora ¦ Static site generator ¦ gen ^Antora(?: ([\d.]+))?
Asciidoctor ¦ Static site generator ¦ gen ^Asciidoctor(?: ([\d.]+))?
Docutils ¦ Static site generator ¦ gen ^Docutils(?: ([\d.]+))? → Python
Pandoc ¦ Static site generator ¦ gen ^pandoc(?: ([\d.]+))?
Quarto ¦ Static site generator ¦ gen ^quarto-([\d.]+)
R Markdown / bookdown ¦ Static site generator ¦ gen ^(?:bookdown|distill)(?: ([\d.]+))? → R
Docsify ¦ Static site generator ¦ html \$docsify ¦ url docsify(?:\.min)?\.js
Quartz ¦ Static site generator ¦ gen ^Quartz
Obsidian Publish ¦ Hosting ¦ url publish\.obsidian\.md
Org mode ¦ Static site generator ¦ gen ^Org[ -]mode
LaTeX2HTML ¦ Static site generator ¦ gen ^LaTeX2HTML(?: v?([\w.]+))?
Microsoft Word ¦ Editor ¦ gen ^Microsoft Word(?: (\d+))?
Microsoft FrontPage ¦ Editor ¦ gen ^Microsoft FrontPage(?: ([\d.]+))?
Adobe Muse ¦ Site builder ¦ gen ^(?:Adobe )?Muse
iWeb ¦ Site builder ¦ gen ^iWeb
Nicepage ¦ Site builder ¦ gen ^Nicepage(?: ([\d.]+))?
Mobirise ¦ Site builder ¦ gen ^Mobirise(?: v([\d.]+))?
WebSite X5 ¦ Site builder ¦ gen ^Incomedia WebSite X5
Strikingly ¦ Site builder ¦ url \.strikinglycdn\.com
Softr ¦ Site builder ¦ url softr-(?:prod|files)
Google Sites ¦ Site builder ¦ url \bsites\.google\.com ¦ html atari\.view
Zen Cart ¦ E-commerce ¦ gen ^Zen Cart|shopping cart program by Zen Cart → PHP
osCommerce ¦ E-commerce ¦ cook ^osCsid$ → PHP
X-Cart ¦ E-commerce ¦ gen ^X-Cart(?: ([\d.]+))? → PHP
nopCommerce ¦ E-commerce ¦ gen ^nopCommerce → .NET
Thelia ¦ E-commerce ¦ gen ^Thelia → PHP
Gambio ¦ E-commerce ¦ gen ^Gambio → PHP
JTL-Shop ¦ E-commerce ¦ gen ^JTL-Shop → PHP
Shoptet ¦ E-commerce ¦ gen ^Shoptet
OXID eShop ¦ E-commerce ¦ html OXID eSales → PHP
WiziShop ¦ E-commerce ¦ url \.wizishop\.
Lightspeed eCom ¦ E-commerce ¦ url \.webshopapp\.com
Volusion ¦ E-commerce ¦ url \.volusion\.com ¦ cook ^vsettings
Spryker ¦ E-commerce ¦ head x-spryker-
Cafe24 ¦ E-commerce ¦ url \.cafe24(?:img)?\.com
Snowplow ¦ Analytics ¦ js snowplow/
Clicky ¦ Analytics ¦ url static\.getclicky\.com
StatCounter ¦ Analytics ¦ url \.statcounter\.com
Histats ¦ Analytics ¦ url \.histats\.com
Woopra ¦ Analytics ¦ url static\.woopra\.com
Lucky Orange ¦ Analytics ¦ url \.luckyorange\.(?:com|net)
Inspectlet ¦ Analytics ¦ url cdn\.inspectlet\.com
Smartlook ¦ Analytics ¦ url \.smartlook\.(?:com|cloud)
Pendo ¦ Analytics ¦ url \.pendo\.io
Parse.ly ¦ Analytics ¦ url cdn\.parsely\.com
Countly ¦ Analytics ¦ js Countly.init
Naver Analytics ¦ Analytics ¦ url wcs\.naver\.(?:net|com)
Mail.ru / VK top ¦ Analytics ¦ url top-fwz1\.mail\.ru|top\.mail\.ru
VK Pixel ¦ Advertising ¦ url vk\.com/js/api/openapi|vk\.com/rtrg
Reddit Pixel ¦ Advertising ¦ url redditstatic\.com/ads
Adform ¦ Advertising ¦ url \.adform\.net
AppNexus / Xandr ¦ Advertising ¦ url \.adnxs\.com
The Trade Desk ¦ Advertising ¦ url \.adsrvr\.org
Yandex Direct ¦ Advertising ¦ url yandex\.ru/ads|an\.yandex\.ru
Omnisend ¦ Marketing ¦ url omnisnippet1\.com
Drip ¦ Marketing ¦ url tag\.getdrip\.com
Customer.io ¦ Marketing ¦ url (?:assets|cdp)\.customer\.io
Oracle Eloqua ¦ Marketing ¦ url \.en25\.com|\.eloqua\.com
Mautic ¦ Marketing ¦ url /mtc\.js ¦ cook ^mtc_id$
Attentive ¦ Marketing ¦ url \.attn\.tv
Iterable ¦ Marketing ¦ conn api\.iterable\.com
Yotpo ¦ Reviews ¦ url \.yotpo\.com
Judge.me ¦ Reviews ¦ url \bjudge\.me/|judgeme
Bazaarvoice ¦ Reviews ¦ url \.bazaarvoice\.com
Avis Vérifiés ¦ Reviews ¦ url avis-verifies\.com|netreviews
CookieYes ¦ Consent ¦ url cdn-cookieyes\.com
Termly ¦ Consent ¦ url app\.termly\.io
Sourcepoint ¦ Consent ¦ url \.privacy-mgmt\.com|sp-prod\.net
Klaro ¦ Consent ¦ js klaro-
Civic Cookie Control ¦ Consent ¦ url civiccomputing\.com
Commanders Act ¦ Tag manager ¦ url \.(?:tagcommander|commander1)\.com
Matomo Tag Manager ¦ Tag manager ¦ url /container_\w{8}\.js
Ensighten ¦ Tag manager ¦ url \.ensighten\.com
Elasticsearch ¦ Database ¦ head x-elastic-product
CouchDB ¦ Database ¦ head server=^CouchDB/([\d.]+) → Erlang
ClickHouse ¦ Database ¦ head x-clickhouse-summary
InfluxDB ¦ Database ¦ head x-influxdb-version=v?([\d.]+)
MinIO ¦ Storage ¦ head server=^MinIO
Ceph Object Gateway ¦ Storage ¦ head server=^Ceph Object Gateway
SeaweedFS ¦ Storage ¦ head server=^SeaweedFS(?: ([\d.]+))?
Sonatype Nexus ¦ Development ¦ head server=^Nexus/([\d.]+)
JFrog Artifactory ¦ Development ¦ head x-jfrog-version=Artifactory/([\d.]+) ¦ head server=^Artifactory(?:/([\d.]+))?
TeamCity ¦ Development ¦ head teamcity-node-id ¦ html <title>[^<]*TeamCity
Bitbucket ¦ Development ¦ meta application-name=^Bitbucket
Gogs ¦ Development ¦ cook ^i_like_gogs|^i_like_gogits
Gerrit ¦ Development ¦ html Gerrit Code Review
Concourse ¦ Development ¦ head x-concourse-version=([\d.]+)
Argo CD ¦ Administration ¦ html <title>Argo CD
Harbor ¦ Development ¦ html <title>Harbor</title>
Portainer ¦ Administration ¦ html <title>Portainer
Rancher ¦ Administration ¦ html <title>Rancher
Prometheus ¦ Monitoring ¦ html <title>Prometheus
Alertmanager ¦ Monitoring ¦ html <title>Alertmanager
Jaeger ¦ Monitoring ¦ html <title>Jaeger UI
Zabbix ¦ Monitoring ¦ cook ^zbx_session ¦ html Zabbix SIA → PHP
Nagios ¦ Monitoring ¦ html <title>Nagios|Nagios(?:®|&reg;)? Core
Icinga Web ¦ Monitoring ¦ cook ^Icingaweb2
Netdata ¦ Monitoring ¦ html <title>netdata
Graylog ¦ Monitoring ¦ head x-graylog-node-id
Splunk ¦ Monitoring ¦ head server=^Splunkd ¦ cook ^splunkweb_
Uptime Kuma ¦ Monitoring ¦ html <title>Uptime Kuma
Metabase ¦ Data ¦ cook ^metabase\. ¦ html <title>Metabase
Apache Superset ¦ Data ¦ html <title>Superset
Redash ¦ Data ¦ html <title>Redash
Apache Airflow ¦ Data ¦ html <title>[^<]{0,40}Airflow
JupyterHub ¦ Data ¦ head x-jupyterhub-version=([\d.]+) → Python
Jupyter ¦ Data ¦ html jupyter-config-data → Python
MLflow ¦ Machine learning ¦ html <title>MLflow
Open WebUI ¦ Machine learning ¦ html <title>Open WebUI
Ollama ¦ Machine learning ¦ html ^Ollama is running
ComfyUI ¦ Machine learning ¦ html <title>ComfyUI
Adminer ¦ Administration ¦ cook ^adminer_ ¦ html <title>[^<]*Adminer → PHP
pgAdmin ¦ Administration ¦ cook ^pga4_session ¦ html <title>pgAdmin → Python
RabbitMQ ¦ Administration ¦ html <title>RabbitMQ Management → Erlang
HashiCorp Consul ¦ Administration ¦ html <title>Consul ¦ head x-consul-index
HashiCorp Vault ¦ Administration ¦ html <title>Vault</title> ¦ head x-vault-token
Webmin ¦ Administration ¦ head server=^MiniServ(?:/([\d.]+))? → Perl
Cockpit ¦ Administration ¦ html <title>Cockpit</title>|cockpit/static
Proxmox VE ¦ Administration ¦ head server=^pve-api-daemon(?:/([\d.]+))? ¦ html <title>[^<]*Proxmox
VMware ESXi / vSphere ¦ Administration ¦ html ID_EESX_Welcome|<title>vSphere
Froxlor ¦ Hosting panel ¦ html <title>[^<]*Froxlor → PHP
DirectAdmin ¦ Hosting panel ¦ head server=^DirectAdmin(?: Daemon)?(?: v([\d.]+))?
ISPConfig ¦ Hosting panel ¦ html <title>ISPConfig → PHP
authentik ¦ Authentication ¦ cook ^authentik_ ¦ head x-authentik-id
Authelia ¦ Authentication ¦ html <title>[^<]*Authelia
Shibboleth ¦ Authentication ¦ cook ^_shibsession_ ¦ url /idp/profile/SAML2
CAS ¦ Authentication ¦ cook ^TGC$|^CASTGC
n8n ¦ Automation ¦ html <title>n8n
Node-RED ¦ Automation ¦ html <title>Node-RED → Node.js
Home Assistant ¦ Automation ¦ html <title>Home Assistant → Python
Nuxeo ¦ Business software ¦ cook ^nuxeo ¦ html nuxeo- → Java
Alfresco ¦ Business software ¦ cook ^alf[A-Z]|^Alfresco-CSRFToken → Java
Dolibarr ¦ Business software ¦ cook ^DOLSESSID_ → PHP
GLPI ¦ Business software ¦ cook ^glpi_ ¦ html <title>[^<]*GLPI → PHP
SuiteCRM / SugarCRM ¦ Business software ¦ cook ^sugar_user_theme|^ck_login_id_20 → PHP
Redmine ¦ Project management ¦ meta description=^Redmine ¦ cook ^_redmine_session → Ruby on Rails
OpenProject ¦ Project management ¦ cook ^_open_project_session → Ruby on Rails
Mantis ¦ Project management ¦ cook ^MANTIS_ → PHP
Bugzilla ¦ Project management ¦ cook ^Bugzilla_ ¦ html <title>[^<]*Bugzilla → Perl
Trac ¦ Project management ¦ cook ^trac_(?:session|form_token) → Python
Taiga ¦ Project management ¦ html <title>Taiga
Vaultwarden / Bitwarden ¦ Authentication ¦ html <title>(?:Vaultwarden|Bitwarden)[^<]*Web
Mattermost ¦ Chat ¦ html <title>Mattermost ¦ cook ^MMAUTHTOKEN
Rocket.Chat ¦ Chat ¦ html <title>[^<]*Rocket\.Chat|__meteor_runtime_config__[^<]*rocketchat
Element (Matrix) ¦ Chat ¦ html <title>Element</title> ¦ js matrix-js-sdk
Zulip ¦ Chat ¦ cook ^__Host-sessionid|zulip ¦ html <title>[^<]*Zulip
SOGo ¦ Webmail ¦ html /SOGo\.woa/|<title>SOGo
Horde ¦ Webmail ¦ cook ^Horde$ → PHP
RainLoop / SnappyMail ¦ Webmail ¦ cook ^rl(?:session|spec) → PHP
SquirrelMail ¦ Webmail ¦ cook ^SQMSESSID → PHP
Jellyfin ¦ Media server ¦ html <title>Jellyfin
Plex ¦ Media server ¦ head x-plex-protocol
Emby ¦ Media server ¦ html <title>Emby
Navidrome ¦ Media server ¦ html <title>Navidrome
Immich ¦ Media server ¦ html <title>Immich
Transmission ¦ Media server ¦ head x-transmission-session-id ¦ head server=^Transmission
qBittorrent ¦ Media server ¦ html <title>qBittorrent
Sonarr / Radarr ¦ Media server ¦ html <title>(?:Sonarr|Radarr|Lidarr|Prowlarr)
Synology DSM ¦ Network device ¦ html SYNO\.SDS|synoSDSjslib
QNAP QTS ¦ Network device ¦ html /cgi-bin/QTS\.cgi|<title>QNAP
TrueNAS ¦ Network device ¦ html <title>TrueNAS
OpenWrt (LuCI) ¦ Network device ¦ url /luci-static/ ¦ html /luci-static/|/cgi-bin/luci
pfSense ¦ Network device ¦ html <title>pfSense|/css/pfSense → PHP
OPNsense ¦ Network device ¦ html <title>[^<]*OPNsense → PHP
UniFi ¦ Network device ¦ html <title>UniFi
MikroTik RouterOS ¦ Network device ¦ html <title>RouterOS
FRITZ!Box ¦ Network device ¦ html <title>FRITZ!Box
DD-WRT ¦ Network device ¦ html <title>[^<]*DD-WRT
Pi-hole ¦ Network device ¦ head x-pi-hole ¦ html <title>Pi-hole
AdGuard Home ¦ Network device ¦ html <title>AdGuard Home
Hikvision ¦ Network device ¦ head server=^(?:App-webs|DNVRS-Webs|DVRDVS-Webs|Hikvision-Webs)
HP printer ¦ Network device ¦ head server=^HP HTTP Server
CUPS ¦ Network device ¦ head server=^CUPS(?:/([\d.]+))? ¦ html <title>[^<]*CUPS ([\d.]+)
HPE iLO ¦ Network device ¦ head server=HPE?-iLO-Server(?:/([\d.]+))?
Dell iDRAC ¦ Network device ¦ html <title>[^<]*iDRAC ¦ url /restgui/
Tasmota ¦ Network device ¦ head server=^Tasmota/([\d.]+)
Shelly ¦ Network device ¦ head server=^Shelly(?:HTTP)?/([\d.]+)
OctoPrint ¦ Network device ¦ html <title>OctoPrint → Python
GoAhead ¦ Embedded server ¦ head server=^GoAhead
Boa ¦ Embedded server ¦ head server=^Boa(?:/([\d.]+))?
RomPager ¦ Embedded server ¦ head server=RomPager(?:/([\d.]+))?
uc-httpd ¦ Embedded server ¦ head server=^uc-httpd(?: ([\d.]+))?
Mongoose ¦ Embedded server ¦ head server=^Mongoose(?:/([\d.]+))?
Fortinet SSL VPN ¦ Remote access ¦ html /remote/(?:login|fgt_lang) ¦ head server=^x{8}-x{5}$
Palo Alto GlobalProtect ¦ Remote access ¦ url /global-protect/ ¦ html GlobalProtect Portal
Cisco ASA / Secure Client ¦ Remote access ¦ url /\+CSCO[A-Z]\+/ ¦ cook ^webvpn
Citrix Gateway ¦ Remote access ¦ url /logon/LogonPoint/|/vpn/js/ ¦ cook ^NSC_
Ivanti Connect Secure ¦ Remote access ¦ url /dana-(?:na|cached)/ ¦ cook ^DSSIGNIN
SonicWall ¦ Remote access ¦ head server=^SonicWALL
Check Point ¦ Remote access ¦ head server=^Check Point SVN foundation
Apache Guacamole ¦ Remote access ¦ html <title>[^<]*Guacamole|guacamole-common-js → Java
noVNC ¦ Remote access ¦ html <title>noVNC ¦ js noVNC_
ngrok ¦ Proxy ¦ head ngrok-trace-id ¦ head ngrok-error-code
Skipper ¦ Proxy ¦ head server=^Skipper
nghttpx ¦ Proxy ¦ head server=^nghttpx
Tinyproxy ¦ Proxy ¦ head via=tinyproxy(?:/([\d.]+))?
Barracuda WAF ¦ Firewall ¦ cook ^barra_counter_session|^BNI__BARRACUDA
FortiWeb ¦ Firewall ¦ cook ^FORTIWAFSID
Wallarm ¦ Firewall ¦ head server=^nginx-wallarm
Reblaze ¦ Bot protection ¦ cook ^rbzid$ ¦ head server=^Reblaze
Radware ¦ Bot protection ¦ url \.perfdrive\.com ¦ cook ^uzmx
Anubis ¦ Bot protection ¦ html /\.within\.website/x/cmd/anubis
ALTCHA ¦ CAPTCHA ¦ tag altcha-widget
mCaptcha ¦ CAPTCHA ¦ url mcaptcha
Bitrise CodePush / Expo Updates ¦ Mobile shell ¦ head expo-protocol-version
Shopify Oxygen ¦ Hosting ¦ head oxygen-full-page-cache ¦ head powered-by=^Shopify, Oxygen
Deno Deploy ¦ Hosting ¦ head server=^deno/ → Deno
Koyeb ¦ Hosting ¦ head server=koyeb ¦ head x-koyeb-
Scalingo ¦ Hosting ¦ url \.scalingo\.io
Clever Cloud ¦ Hosting ¦ head sozu-id
Alwaysdata ¦ Hosting ¦ head via=alproxy
Hostinger ¦ Hosting ¦ head server=^hcdn ¦ head platform=^hostinger
Gandi Simple Hosting ¦ Hosting ¦ head x-gandi-
Surge ¦ Hosting ¦ head server=^SurgeCDN
Neocities ¦ Hosting ¦ head server=^neocities
Codeberg Pages ¦ Hosting ¦ url \.codeberg\.page
Alibaba Cloud CDN ¦ CDN ¦ head eagleid ¦ head via=\.cn\d+\.alicdn|kunlun
Tencent Cloud CDN ¦ CDN ¦ head x-nws-log-uuid
Baidu Yunjiasu ¦ CDN ¦ head server=^yunjiasu
Qiniu ¦ CDN ¦ head x-qiniu-zone ¦ head x-qnm-cache
Azion ¦ CDN ¦ head server=^Azion
CacheFly ¦ CDN ¦ head server=^CFS ¦ head x-cf1=
Edgio / Limelight ¦ CDN ¦ head server=^EdgePrism ¦ head x-llid
Akamai NetStorage ¦ Storage ¦ head server=^AkamaiNetStorage
ZeroSSL ¦ Certificate ¦ cert ZeroSSL`;

interface Signal { kind: string; key?: string; re?: RegExp; text?: string }
interface Rule { name: string; cat: string; sig: Signal[]; implies: string[] }
let rules: Rule[] | undefined;
function load(): Rule[] {
  return (rules ??= RULES.trim().split('\n').map((l) => {
    const [left, imp] = l.split(' → '), [name, cat, ...sig] = left.split(' ¦ ').map((s) => s.trim());
    return { name, cat, implies: imp ? imp.split(',').map((s) => s.trim()) : [], sig: sig.map((s): Signal => {
      const i = s.indexOf(' '), kind = i < 0 ? s : s.slice(0, i), rest = s.slice(i + 1);
      if (kind === 'js' || kind === 'css') return { kind, text: rest };
      if (kind === 'tag') return { kind, key: rest };
      if (kind === 'head' || kind === 'meta' || kind === 'dns') { const j = rest.indexOf('='), key = j < 0 ? rest : rest.slice(0, j); return { kind, key: kind === 'dns' ? key.toLowerCase() : key, re: j < 0 ? undefined : new RegExp(rest.slice(j + 1), 'i') }; }
      return { kind, re: new RegExp(rest, kind === 'jsv' ? '' : kind === 'url' || kind === 'conn' ? 'im' : 'i') };
    }) };
  }));
}
export const techCount = (): number => load().length;

/** Everything that the rules look at. `scripts` and `styles`: address (or place) and text. */
export interface Seen {
  pages: { url: string; html: string; meta: [string, string][]; elements: string[] }[]; headers: { url: string; list: [string, string][] }[]; cookies: string[]; urls: string[]; hosts: string[];
  scripts: { url: string; text: string }[]; styles: { url: string; text: string }[]; dns?: Record<string, string[] | undefined>; cert?: string;
}
export interface Tech { name: string; category: string; version?: string; evidence: string; implied?: boolean }
const version = (m: RegExpExecArray | RegExpMatchArray | null): string | undefined => m?.slice(1).find((x) => x && /^[\w.+-]{1,40}$/.test(x) && /\d/.test(x));
export function technologies(s: Seen): Tech[] {
  const out = new Map<string, Tech>(), urls = s.urls.join('\n'), hosts = s.hosts.join('\n');
  // A name counts as a word of its own: “rollbar” is not in “scrollbar”
  const word = (t: string, s: string): boolean => { const own = /^[a-z0-9]/i.test(s); for (let i = t.indexOf(s); i >= 0; i = t.indexOf(s, i + 1)) if (!own || !i || !/[a-z0-9]/i.test(t[i - 1])) return true; return false; };
  const has = (text: string, l: { url: string; text: string }[]): { url: string; text: string } | undefined => l.find((x) => word(x.text, text));
  for (const r of load()) {
    let ev = '', ver: string | undefined; const found = (e: string, v?: string): void => { if (!ev) ev = e; if (v && !ver) ver = v; };
    for (const g of r.sig) {
      switch (g.kind) {
        case 'gen': for (const p of s.pages) for (const [k, v] of p.meta) if (k === 'generator') { const m = g.re!.exec(v); if (m) found(`generator: ${cutText(v, 60)}`, version(m)); } break;
        case 'meta': for (const p of s.pages) for (const [k, v] of p.meta) if (k === g.key!.toLowerCase() || (/[\\[\]]/.test(g.key!) && new RegExp(`^${g.key}$`, 'i').test(k))) { const m = g.re!.exec(v); if (m) found(`meta ${k}: ${cutText(v, 60)}`, version(m)); } break;
        case 'head': for (const h of s.headers) for (const [k, v] of h.list) if (k === g.key || (g.key!.endsWith('-') && k.startsWith(g.key!))) { const m = g.re ? g.re.exec(v) : [v]; if (m) found(`header ${k}: ${cutText(v, 80)}`, g.re ? version(m as RegExpExecArray) : undefined); } break;
        case 'cook': { const c = s.cookies.find((x) => g.re!.test(x)); if (c) found(`cookie ${c}`); break; }
        case 'url': { const m = g.re!.exec(urls); if (m) { const a = urls.lastIndexOf('\n', m.index) + 1, e = urls.indexOf('\n', m.index); found(`address ${cutText(urls.slice(a, e < 0 ? undefined : e), 120)}`, version(m)); } break; }
        case 'conn': { const m = g.re!.exec(hosts); if (m) { const a = hosts.lastIndexOf('\n', m.index) + 1, e = hosts.indexOf('\n', m.index); found(`host ${hosts.slice(a, e < 0 ? undefined : e)} in the code`); } break; }
        case 'html': for (const p of s.pages) { const m = g.re!.exec(p.html); if (m) { found(`page source: ${cutText(m[0].replace(/\s+/g, ' '), 80)}`, version(m)); break; } } break;
        case 'tag': { const p = s.pages.find((x) => x.elements.includes(g.key!)); if (p) found(`element <${g.key}>`); break; }
        case 'js': { const f = has(g.text!, s.scripts); if (f) found(`“${g.text}” in ${cutText(f.url, 100)}`); break; }
        case 'css': { const f = has(g.text!, s.styles); if (f) found(`“${g.text}” in ${cutText(f.url, 100)}`); break; }
        case 'dns': for (const v of s.dns?.[g.key!] ?? []) if (g.re!.test(v)) { found(`${g.key!.toUpperCase()} record: ${cutText(v, 80)}`); break; } break;
        case 'cert': if (s.cert && g.re!.test(s.cert)) found(`certificate issued by ${cutText(s.cert, 60)}`); break;
      }
    }
    if (ev && !ver) { const j = r.sig.find((g) => g.kind === 'jsv'); if (j) for (const f of s.scripts) { const m = j.re!.exec(f.text); if (m) { ver = version(m); if (ver) break; } } }
    if (!ev) { const j = r.sig.length === 1 && r.sig[0].kind === 'jsv' ? r.sig[0] : undefined; if (j) for (const f of s.scripts) { const m = j.re!.exec(f.text); if (m) { found(`${cutText(f.url, 100)}`, version(m)); break; } } }
    if (ev) out.set(r.name, { name: r.name, category: r.cat, ...(ver ? { version: ver } : {}), evidence: ev });
  }
  // What a technology implies, when nothing else showed it
  const cats = new Map(load().map((r) => [r.name, r.cat]));
  for (let i = 0, l = [...out.keys()]; i < l.length; i++) for (const n of load().find((r) => r.name === l[i])?.implies ?? []) if (!out.has(n)) { out.set(n, { name: n, category: cats.get(n) ?? (/^(PHP|Java|Python|Ruby|Go|Dart|Elixir|Erlang|\.NET|Haskell|Perl|Tcl|Common Lisp|Racket|OCaml|Smalltalk|C\+\+|Rust|Crystal|Kotlin|Scala|Delphi|R)$/.test(n) ? 'Language' : /SQL/.test(n) ? 'Database' : n === 'WebAssembly' ? 'WebAssembly' : 'Runtime'), evidence: `implied by ${l[i]}`, implied: true }); l.push(n); }
  return [...out.values()];
}

/** A version that only the licence banner or the address of the library states. */
export function dated(l: Tech[], libs: Lib[]): Tech[] { const by = new Map(libs.filter((x) => x.version).map((x) => [x.name.toLowerCase().replace(/\.js$/, ''), x.version!])); return l.map((t) => (t.version ? t : { ...t, ...(by.has(t.name.toLowerCase().replace(/\.js$/, '')) ? { version: by.get(t.name.toLowerCase().replace(/\.js$/, '')) } : {}) })); }
export interface Lib { name: string; version?: string; where: string; how: string }
const CDNS: [RegExp, string][] = [
  [/^https?:\/\/(?:cdn\.)?jsdelivr\.net\/(?:npm|gh)\/((?:@[\w.-]+\/)?[\w.-]+(?:\/[\w.-]+)?)@([\w.-]+)/, 'jsDelivr'], [/^https?:\/\/(?:unpkg\.com|esm\.sh|cdn\.skypack\.dev|ga\.jspm\.io\/npm:|esm\.run)\/?((?:@[\w.-]+\/)?[\w.-]+)@([\w.-]+)/, 'CDN'],
  [/^https?:\/\/cdnjs\.cloudflare\.com\/ajax\/libs\/([\w.-]+)\/([\w.-]+)\//, 'cdnjs'], [/^https?:\/\/ajax\.googleapis\.com\/ajax\/libs\/([\w.-]+)\/([\w.-]+)\//, 'Google'], [/^https?:\/\/ajax\.aspnetcdn\.com\/ajax\/([\w.-]+)\/([\d.]+)\//, 'Microsoft'],
  [/^https?:\/\/code\.jquery\.com\/(jquery(?:-ui|-migrate|\.mobile)?)-(\d[\w.]*?)(?:\.slim)?(?:\.min)?\.js/, 'jQuery'], [/^https?:\/\/(?:maxcdn|stackpath|netdna)\.bootstrapcdn\.com\/([\w-]+)\/([\d.]+)\//, 'BootstrapCDN'], [/^https?:\/\/(?:lib\.baomitu|cdn\.bootcdn|cdn\.staticfile)\.(?:com|net|org)\/(?:ajax\/libs\/)?([\w.-]+)\/([\d][\w.-]*)\//, 'CDN'],
];
/** Libraries with their version, from their address on a public CDN and from the licence banner at the top of their code. */
export function libraries(s: Pick<Seen, 'urls' | 'scripts' | 'styles'>): Lib[] {
  const out = new Map<string, Lib>(), add = (name: string, version: string | undefined, where: string, how: string): void => { const k = name.toLowerCase().replace(/(\.min)?\.js$/, ''); const o = out.get(`${k}@${version ?? ''}`) ?? (version ? undefined : [...out.values()].find((x) => x.name.toLowerCase() === k)); if (!o && out.size < 5000) out.set(`${k}@${version ?? ''}`, { name, version, where, how }); };
  for (const u of s.urls) for (const [re, how] of CDNS) { const m = re.exec(u); if (m) { add(m[1], m[2], u, `address on ${how}`); break; } }
  for (const f of [...s.scripts, ...s.styles]) for (const m of f.text.matchAll(/\/\*[*!]?(?:\s|\*)*(?:@(?:license|preserve|name)\s+)?([A-Za-z][\w.@/ -]{1,50}?)(?:\.js)?(?:\s+-)?(?:,?\s+v(?:ersion)?\.?:?\s*|\s+|@)(\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)\b/g)) {
    const n = m[1].trim().replace(/^(?:the|this)\s+/i, ''); if (n.length < 2 || /^(?:copyright|licensed|license|version|released|date|build|generated|since|use|file|eslint|istanbul|jshint|webpack|module|chunk|step|part|section|rgb|css|html|ie|ios|android|chrome|firefox|safari|node|es)$/i.test(n) || /\b(?:copyright|license|http)\b/i.test(n)) continue;
    add(n, m[2], f.url, 'licence banner');
  }
  return [...out.values()].sort((a, b) => a.name.localeCompare(b.name));
}

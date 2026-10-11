function e(){const t=window.sitefortData?.locale?.replace(/_/g,"-");if(t)try{return Intl.getCanonicalLocales(t)[0]}catch{return t.split("-")[0]||void 0}}export{e as w};

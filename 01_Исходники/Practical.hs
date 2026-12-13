module Practical where

import Control.Monad (forM, forM_, unless)
import Data.Char (isSpace)
import Data.List (find, intercalate, isInfixOf, nub)
import Data.Maybe (listToMaybe)
import System.Directory (createDirectoryIfMissing)
import System.Exit (exitFailure, exitSuccess)
import System.FilePath ((</>))
import System.IO (hFlush, stdout)
import System.IO.Error (catchIOError, isEOFError)
import System.Process (callProcess)
import Text.Printf (printf)
import Text.Read (readMaybe)

import Analysis
import Attacks
import Model
import Monitoring
import Flight
import Telemetry
import Tree

models :: [(Profile, Attack)]
models = zip profiles allAttacks

profileOf :: Attack -> Maybe Profile
profileOf attack = listToMaybe [profile | (profile, model) <- models, attackName model == attackName attack]

ask :: String -> IO String
ask label = do
    unless (null label) (putStr (label ++ " "))
    hFlush stdout
    catchIOError getLine $ \err ->
        if isEOFError err
            then putStrLn "\nВвод завершён." >> exitSuccess
            else ioError err

askChecked :: String -> (String -> Either String a) -> IO a
askChecked label check = do
    input <- ask label
    case check input of
        Left err -> putStrLn err >> askChecked label check
        Right value -> pure value

parseInteger :: String -> Either String Int
parseInteger input = case readMaybe input :: Maybe Integer of
    Just n
        | n >= toInteger (minBound :: Int) && n <= toInteger (maxBound :: Int) ->
            Right (fromInteger n)
        | otherwise -> Left "Целое число вне допустимого диапазона."
    Nothing -> Left "Введите целое число:"

numberInRange :: Int -> Int -> String -> String -> Either String Int
numberInRange lower upper message input = do
    n <- parseInteger input
    if n >= lower && n <= upper then Right n else Left message

findTrial :: [Trial] -> String -> Either String Trial
findTrial cases text = do
    number <- parseInteger text
    maybe (Left "Нет испытания с таким номером.") Right (find ((== number) . trialNo) cases)

telemetryMenu :: Attack -> IO ()
telemetryMenu attack = case profileOf attack of
    Nothing -> putStrLn "Нет профиля мониторинга."
    Just profile -> do
        putStrLn ("Контролируемая подсистема: " ++ component profile)
        mapM_ (putStrLn . ruleText) (rulesFor profile)
        putStrLn "\n1. Показать список испытаний"
        putStrLn "2. Прогнать выбранное испытание"
        putStrLn "3. Ввести измерения и допуски вручную"
        putStrLn "0. Назад"
        action <- askChecked "Выберите действие:" (numberInRange 0 3 "Неизвестная команда.")
        let cases = allTrials attack profile
        case action of
            1 -> mapM_ (putStrLn . brief attack) cases
            2 -> do
                test <- askChecked "Номер испытания:" (findTrial cases)
                showTrial attack profile test (rulesFor profile)
            3 -> manualTrial attack profile
            _ -> pure ()

-- Изменения правила и рядов применяются только после проверки всех стадий.
manualTrial :: Attack -> Profile -> IO ()
manualTrial attack profile = do
    trial <- askChecked "Номер начального испытания (Enter — первое):" $ \text ->
        findTrial (allTrials attack profile) (if all isSpace text then "1" else text)
    edit (input trial) (rulesFor profile)
  where
    editableRules = zip [1 :: Int ..] . filter ((/= PayloadFault) . metric)
    edit obs rules = do
        putStrLn "Показатели профиля:"
        forM_ (editableRules rules) $ \(n, r) -> putStrLn (show n ++ ". " ++ ruleText r)
        selectAction obs rules

    selectAction obs rules = do
        select <- ask "Номер показателя. Р — прогнать, С — показать ряды, Н — наблюдения, 0 — назад:"
        case words select of
            ["Р"] -> do
                showObservations obs
                printResult attack (chooseRoute attack profile rules obs)
            ["С"] -> showObservations obs >> edit obs rules
            ["Н"] -> editChoice obs >>= (\updated -> edit updated rules)
            _ -> case parseInteger select of
                Right 0 -> pure ()
                Right n | Just rule <- lookup n (editableRules rules) -> editRule obs rules rule
                _ -> putStrLn "Выберите показатель или команду из списка." >> selectAction obs rules

    editRule obs rules rule = do
        let withRule replacement =
                [if metric q == metric replacement then replacement else q | q <- rules]
            derived = metric rule == ChargeDrop
            stages = [beforeResponse obs, afterRecovery obs, afterContainment obs, flightObservation obs]
        newRule <- askChecked "Опорное значение, допуск, критический допуск, число секунд через пробел (Enter — сохранить):" $ \text -> do
            candidate <- updateRule rule text
            -- Скорость падения заряда не имеет отдельного вводимого ряда.
            if derived then mapM_ (evaluate (withRule candidate)) stages else pure ()
            pure candidate
        let newRules = withRule newRule
            readStage prompt previous =
                askChecked prompt (updateSeries newRules newRule previous)
        updated <- if derived
            then do
                putStrLn "Скорость вычисляется по соседним отсчётам. Для изменения ряда выберите уровень заряда аккумулятора."
                pure obs
            else Observations
                <$> readStage "Ряд до реакции через пробел (для PacketLoss/PriorityLoss также ожидаемые:полученные):" (beforeResponse obs)
                <*> readStage "Ряд после парирования (Enter — сохранить):" (afterRecovery obs)
                <*> readStage "Ряд после ограничения последствий (Enter — сохранить):" (afterContainment obs)
                <*> readStage "Последний ряд бортового журнала (Enter — сохранить):" (flightObservation obs)
                <*> pure (inputStates obs)
        edit updated newRules

    editChoice obs = do
        let numbered = zip [1 :: Int ..] (nub (choices (attackTree attack)))
        forM_ numbered $ \(n,(gate,name,labels)) -> do
            putStrLn (show n ++ ". " ++ name ++ " (текущее "
                ++ maybe "не задано" show (lookup gate (inputStates obs)) ++ ")")
            forM_ (zip [0 :: Int ..] labels) $ \(j,label) ->
                putStrLn ("   " ++ show j ++ ". " ++ label)
        selected <- askChecked "Номер наблюдения (Enter — назад):" $ \text ->
            if all isSpace text then Right Nothing else do
                n <- numberInRange 1 (length numbered) "Нет наблюдения с таким номером." text
                pure (lookup n numbered)
        case selected of
            Just (gate,_,labels) -> do
                index <- askChecked "Индекс наблюдённого перехода:"
                    (numberInRange 0 (length labels - 1) "Индекс вне диапазона.")
                pure obs {inputStates = (gate,index) : filter ((/= gate) . fst) (inputStates obs)}
            Nothing -> pure obs
    choices (End _) = []
    choices (Event name _ gate branches) =
        [(gate,name,map branchLabel branches)
        | observational gate]
        ++ concatMap (choices . branchNext) branches

updateRule :: Rule -> String -> Either String Rule
updateRule rule text = do
    candidate <- case words text of
        [] -> Right rule
        [a,b,c,d] | Just ref <- readMaybe a, Just warn <- readMaybe b,
                    Just critical <- readMaybe c, Right duration <- parseInteger d ->
            Right rule {reference = ref, tolerance = warn, criticalTolerance = critical, seconds = duration}
        _ -> Left "Введите три числа и целую длительность."
    validateRule candidate
    pure candidate

updateSeries :: [Rule] -> Rule -> Readings -> String -> Either String Readings
updateSeries rules rule readings text = do
    updated <- case words text of
        [] -> Right readings
        tokens -> do
            values <- traverse parse tokens
            pure [(key, if key == metric rule then values else old) | (key,old) <- readings]
    -- При изменении заряда проверяем также длину производного ряда скорости.
    updated <$ evaluate rules updated
  where
    parse word = case break (== ':') word of
        (x, ':' : y) | elem (metric rule) [PacketLoss, PriorityLoss] ->
            case (parseInteger x, parseInteger y) of
                (Right n, Right received) -> lossPercent n received
                _ -> Left "Введите пару целых счётчиков ожидаемые:полученные."
        _ -> maybe (Left "Введите численные показания через пробел.") Right (readMaybe word)

showObservations :: Observations -> IO ()
showObservations obs = do
    putStrLn ("До реакции: " ++ measurementsText (beforeResponse obs))
    putStrLn ("После попытки парирования: " ++ measurementsText (afterRecovery obs))
    putStrLn ("После попытки ограничить последствия: " ++ measurementsText (afterContainment obs))
    putStrLn ("Последнее бортовое наблюдение: " ++ measurementsText (flightObservation obs))
    putStrLn ("Подтверждения и конфигурация: " ++ intercalate ", "
        [show gate ++ "=" ++ show n | (gate,n) <- inputStates obs,
         observational gate])

observational :: Gate -> Bool
observational (CheckFlight _) = False
observational gate = gate `notElem` [Certain, Residual, Detected, UsbOvervoltage, PayloadType, UsbImpact]

showTrial :: Attack -> Profile -> Trial -> [Rule] -> IO ()
showTrial attack profile trial rules = do
    putStrLn (brief attack trial)
    showObservations (input trial)
    printResult attack (chooseRoute attack profile rules (input trial))

printResult :: Attack -> Either String TrialResult -> IO ()
printResult attack result = case result of
    Left err -> putStrLn ("Выполнение остановлено. " ++ err)
    Right evaluated -> do
        putStr (resultText evaluated)
        putStrLn (resultSummary attack (resultingPath evaluated))

resultSummary :: Attack -> Path -> String
resultSummary attack path =
    intercalate " | " (status : consequences ++ ["P × R × U = " ++ formatNumber 8 risk])
  where
    failed = outcomeIsFailure (attackFailureTrigger attack) (pathOutcome path)
    status = if failed then "Отказ по критерию ФБ" else "Успешное состояние"
    consequences = nub (map consequenceType (outcomeConsequences (pathOutcome path)))
    risk = if failed then pathRisk (attackRank attack) path else 0

brief :: Attack -> Trial -> String
brief attack trial = show (trialNo trial) ++ ". " ++ outcomeName (pathOutcome (expected trial))
    ++ " | " ++ resultSummary attack (expected trial)

boundaryErrors :: Rule -> [String]
boundaryErrors rule = [measure rule ++ " — проверка допуска: " ++ label | (label, ok) <- checks, not ok]
  where
    n = seconds rule
    direction = if comparison rule == Below then -1 else 1
    at d = reference rule + direction * d
    stable = replicate n
    prior = replicate (max 0 (n-1)) (at (criticalTolerance rule + 0.1)) ++ [reference rule]
    checks =
        [ ("граница допуска", ruleLevel rule (stable (at (tolerance rule))) == Normal)
        , ("краткий выброс", ruleLevel rule prior == Normal)
        , ("критическая граница", ruleLevel rule (stable (at (criticalTolerance rule))) == Warning)
        , ("устойчивое критическое отклонение", ruleLevel rule (stable (at (criticalTolerance rule + 0.1))) == Critical)
        ]

trialErrors :: Attack -> Profile -> [String]
trialErrors attack profile =
    concatMap boundaryErrors rules ++ concatMap check (allTrials attack profile)
  where
    rules = rulesFor profile
    check trial = case chooseRoute attack profile rules (input trial) of
        Right evaluated | resultingPath evaluated == expected trial -> rejectedFlag trial evaluated
        Right _ -> [label ++ " выбран другой маршрут."]
        Left err -> [label ++ " " ++ err]
      where label = "Опыт " ++ show (trialNo trial) ++ "."

    -- Для неудачного парирования с двоичным измерением в протоколе должен
    -- быть зарегистрирован отказ функции, даже при отсутствии подтверждения.
    rejectedFlag trial result =
        [ "Опыт " ++ show (trialNo trial) ++ ". Не зарегистрирован отказ дискретной функции после парирования."
        | lookup Recovered (inputStates (input trial)) == Just 1
        , Just spec <- [flightFor (profileNo profile)]
        , rule <- rules
        , metric rule == recoveryMetric spec && unit rule == "флаг"
        , lookup rule (observedRecovered result) /= Just Critical
        ]

-- В контрольной паре меняем только один ряд. Ожидаемые переходы заданы
-- явно, поэтому проверка обнаруживает подмену фактических измерений пресетом.
controlErrors :: Attack -> Profile -> [String]
controlErrors attack profile = case profileNo profile of
    1 -> changing 2 PortSupply [5.45] [5.46]
            "Электрическое воздействие отсутствует" "Защита локализовала отказ в порте"
    23 -> changing 2 IdentityConflict [1,0,1,0,0] [0,1,1,1,0]
            "Не обнаружена" "Отказ успешно парирован"
    27 -> checkChargeDrop
    _ -> []
  where
    -- Берём опыт 27.02 и меняем только ряд заряда после парирования.
    -- При нормальной задержке и достаточном остаточном заряде падение
    -- заряда должно переключить опыт на маршрут 27.04.
    checkChargeDrop = case [test | test <- allTrials attack profile, trialNo test `elem` [2,4]] of
        [baseline, fallback] ->
            let obs = input baseline
                replaceCharge (key, values) = (key, if key == Charge then [60,56,52,48,44] else values)
                changed = obs {afterRecovery = map replaceCharge (afterRecovery obs)}
                run = fmap resultingPath . chooseRoute attack profile (rulesFor profile)
            in ["Контроль скорости падения заряда после парирования не пройден."
               | run obs /= Right (expected baseline) || run changed /= Right (expected fallback)]
        _ -> ["Не найдены контрольные опыты 27.02 и 27.04."]

    changing :: Int -> Metric -> [Double] -> [Double] -> String -> String -> [String]
    changing n key a b first second = case drop (n-1) (allTrials attack profile) of
        trial : _ ->
            let actual = input trial
                quiet = [(metric rule, replicate 5 (reference rule)) | rule <- rulesFor profile]
                run readings = chooseRoute attack profile (rulesFor profile)
                    actual {beforeResponse = [(m,if m==key then readings else xs) | (m,xs) <- quiet]}
                matches needle = either (const False) (isInfixOf needle . renderPath . resultingPath)
            in ["Контроль одного меняющегося параметра не пройден: " ++ show key
               | not (matches first (run a) && matches second (run b))]
        [] -> ["Не найден контрольный случай."]

-- Для каждой уточнённой модели есть контрольная пара. Путь к развилке
-- сохраняется, меняется один ряд. Критическая ветвь отличается конечным
-- состоянием, которое явно задано в модели данного отказа.
causalErrors :: Attack -> Profile -> [String]
causalErrors attack profile = case flightFor (profileNo profile) of
    Just spec -> case unresolved spec of
        Verified key normal abnormal -> checkFinal key normal abnormal
        Fixed ending -> checkRecovery (recoveryMetric spec) ending
    Nothing -> if profileNo profile == 17 then checkCapture else []
  where
    rules = rulesFor profile
    cases = allTrials attack profile
    run obs = resultingPath <$> chooseRoute attack profile rules obs
    replace key row = map (\(m,values) -> (m, if m == key then row else values))
    resultKey = fmap (outcomeName . pathOutcome)
    has gate choice test = lookup gate (inputStates (input test)) == Just choice
    series key level = replicate 5 (exampleValue (ruleFor key) level)

    checkFinal key normal abnormal =
        case [input t | t <- cases, has (CheckFlight key) 0 t] of
            obs : _ ->
                let first = run obs
                    second = run obs {flightObservation = replace key (series key Critical) (flightObservation obs)}
                    prefix = fmap (dropLast . pathSteps)
                    dropLast = reverse . drop 1 . reverse
                in ["Конечное состояние не подтверждено бортовым измерением."
                   | resultKey first /= Right ("БПЛА — " ++ flightText normal)
                      || resultKey second /= Right ("БПЛА — " ++ flightText abnormal)
                      || prefix first /= prefix second]
            [] -> ["Нет контрольного пути с измерением после реакции."]

    checkRecovery key ending = case [input t | t <- cases, has Recovered 0 t] of
        obs : _ ->
            let first = run obs
                source = if key == PayloadFault then VideoMissing else key
                second = run obs {afterRecovery = replace source (series source Critical) (afterRecovery obs)}
            in ["Ухудшение после парирования не изменило состояние защиты данных."
               | resultKey second /= Right ("БПЛА — " ++ flightText ending) || first == second]
        [] -> ["Нет опыта с подтверждением парирования."]

    checkCapture = case cases of
        test : _ ->
            let obs = input test
                initial = run obs
                changed = run obs {beforeResponse = replace Exposure (series Exposure Critical) (beforeResponse obs)}
                state = fmap (outcomeState . pathOutcome)
            in ["Изменение состояния защиты данных должно менять ущерб при одинаковом конечном состоянии БПЛА."
               | resultKey initial == resultKey changed || state initial /= state changed
                 || either (const True) (const False) changed]
        [] -> ["Нет опытов физического захвата."]

auditTelemetry :: IO ()
auditTelemetry = do
    unless (length models == 27 && length profiles == length allAttacks
            && all (`elem` concatMap monitored profiles) [minBound .. maxBound])
        (putStrLn "Не все атаки или типы измерений охвачены." >> exitFailure)
    statuses <- forM models $ \(profile,attack) -> do
        let errors = auditAttack attack ++ trialErrors attack profile ++ controlErrors attack profile
                ++ causalErrors attack profile
        putStrLn (printf "%02d · %d испытаний · %s" (profileNo profile) (length (allTrials attack profile))
            (if null errors then "ПРОЙДЕНО" else intercalate " / " errors))
        pure (null errors)
    if and statuses
        then putStrLn "Аудит моделей и телеметрических испытаний завершён без ошибок."
        else exitFailure

writeResults :: FilePath -> IO ()
writeResults dir = do
    createDirectoryIfMissing True dir
    writeFile (dir </> "modes.tsv") (unlines (modesHeader : concatMap profileRecords models))
    writeFile (dir </> "trials.tsv") (unlines (trialsHeader : concatMap trialRecords models))
    writeFile (dir </> "causal.tsv") (unlines (causalHeader : map causalRecord models))
    writeFile (dir </> "risk.tsv") (unlines (riskHeader : map riskRecord models))
  where
    tab = intercalate "\t"
    modesHeader = tab ["Атака", "Компонент", "Код", "Измерение", "Единица", "Опора", "Сравнение", "Допуск", "Критический допуск", "Секунды"]
    profileRecords (profile,_) =
        [ tab [show (profileNo profile),component profile,show (metric rule),measure rule,unit rule,
               show (reference rule),show (comparison rule),show (tolerance rule),show (criticalTolerance rule),show (seconds rule)]
        | rule <- rulesFor profile ]
    trialsHeader = tab ["Атака","Испытание","До реакции","После парирования","После ограничения","Бортовой журнал","Наблюдения","Оценка до реакции",
        "Ключевое показание последней стадии","Переходы","Конечное состояние БПЛА","Классификация","Вероятность","Статус"]
    trialRecords (profile,attack) = map record (allTrials attack profile)
      where
        record trial =
            let obs = input trial
                result = chooseRoute attack profile (rulesFor profile) obs
                path = either (const (expected trial)) resultingPath result
                status = if Right path == (resultingPath <$> result) && path == expected trial then "OK" else "ОШИБКА"
                chosen = [key | (CheckFlight key, _) <- inputStates obs]
                finalChecks = either id (intercalate ", " . map (\(rule,level) -> show (metric rule) ++ "=" ++ levelLabel level)
                    . filter ((`elem` chosen) . metric . fst) . observedFlight) result
                checks = either id (intercalate ", " . map (\(rule,level) -> show (metric rule) ++ "=" ++ levelLabel level) . observedBefore) result
            in tab [show (profileNo profile),show (trialNo trial),measurementsText (beforeResponse obs),
                measurementsText (afterRecovery obs),measurementsText (afterContainment obs),measurementsText (flightObservation obs),
                intercalate ", " [show gate ++ "=" ++ show index | (gate,index) <- inputStates obs, observational gate],
                checks, finalChecks, intercalate " → " (map stepBranch (pathSteps path)),
                outcomeName (pathOutcome path),resultSummary attack path,formatNumber 10 (pathProbability path),status]
    causalHeader = tab ["Атака","Сигнал исходного нарушения","Проверка парирования","Проверка ограничения",
        "Решение по борту","Конечное состояние после парирования","Конечное состояние при ограничении","Сохраняющееся нарушение","Критическое конечное состояние"]
    causalRecord (profile,_) = tab (show (profileNo profile) : cells)
      where
        cells = case flightFor (profileNo profile) of
            Just spec ->
                [ show (initialMetric spec), show (recoveryMetric spec), show (containmentMetric spec),
                  maybe "Фиксированное конечное состояние БПЛА" show (finalMetric spec),
                  restoredText spec, flightText (limitedEnd spec), residual, critical ]
              where
                (residual,critical) = case unresolved spec of
                    Fixed ending -> (flightText ending, "Конечное состояние определяется нарушением защиты данных")
                    Verified _ normal severe -> (flightText normal, flightText severe)
            Nothing | profileNo profile == 1 ->
                ["PortSupply и Integrity", "Integrity и состояние функций НСУ", "Подтверждение изоляции цепи питания",
                 "Режим аппарата при утрате НСУ", "Выполняет задание при сохранённой НСУ",
                 "Порт отключён, аппарат выполняет задание", "Режим без связи или отказ контроля",
                 "Конечное состояние зависит от режима аппарата и наблюдённого состояния борта"]
            _ ->
                ["PacketLoss и Exposure", "Восстановление аппарата невозможно в модели", "Подтверждение защиты ключей",
                 "Потеря аппарата зафиксирована", "Аппарат потерян", "Аппарат потерян, утечка ограничена",
                 "Аппарат потерян, часть данных доступна", "Аппарат потерян, конфиденциальность ключей нарушена"]
    riskHeader = tab ["Атака","Название","R","Маршрутов","Успех","Парировано","Ограничено","Отказ",
                      "Сумма P","V","L","Статус"]
    riskRecord (profile,attack) = tab [show (profileNo profile), attackName attack,
        show (rankValue (attackRank attack)),show (length paths),show (length (successfulPaths attack)),
        show (length (parriedPaths attack)),show (length (limitedPaths attack)),show (length (failurePaths attack)),
        formatNumber 12 (totalProbability paths), formatNumber 8 v, securityLevelLabel v,
        if null (auditAttack attack) then "OK" else "ОШИБКА"]
      where
        paths = collectPaths (attackTree attack)
        v = calculateVulnerability attack

exportAll :: FilePath -> IO ()
exportAll dir = do
    createDirectoryIfMissing True dir
    forM_ models $ \(profile,attack) -> forM_ (zip [1::Int ..] (views attack)) $ \(kind,(title,tree)) -> do
        let base = dir </> printf "%02d-%d" (profileNo profile) kind
            source = base ++ ".dot"
        writeFile source (renderAttackDot attack title tree)
        callProcess "dot" ["-Tsvg",source,"-o",base ++ ".svg"]
    putStrLn "Экспортировано 216 представлений SVG."

views :: Attack -> [(String, Maybe EventTree)]
views attack =
    [ ("Полное дерево событий", Just (attackTree attack))
    , ("Успешные конечные состояния БАС", successfulTree attack)
    , ("Отказы", failureTree attack)
    , ("Парированные и ограниченные отказы", mitigatedTree attack)
    ] ++ [("Отказы · " ++ label, severityTree severity attack)
         | (severity,label) <- [(Catastrophic,"Катастрофические последствия"),(Hazardous,"Аварийные последствия"),
                                 (Major,"Сложные последствия"),(Minor,"Усложнение условий полёта")]]
